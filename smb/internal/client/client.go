package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Limits of this version.
const (
	// maxSymlinkHops bounds how many links one path may cross.
	maxSymlinkHops = 40

	// defaultDirBuffer is the QUERY_DIRECTORY output buffer size.
	defaultDirBuffer = 64 << 10

	// defaultReadSize is the largest READ sent when Config.ReadSize is 0.
	defaultReadSize = 1 << 20

	// singleCredit is the largest payload a request may carry or ask for
	// without multi-credit support (MS-SMB2 section 3.2.4.1.5): 64 KiB.
	singleCredit = 64 << 10

	// defaultPipeline is the number of READs one ReadAt keeps in flight
	// when Config.Pipeline is 0.
	defaultPipeline = 32

	// defaultMaxEntries bounds one listing when Config.MaxEntries is 0.
	defaultMaxEntries = 100000

	// closeTimeout bounds a CLOSE sent without the caller waiting.
	closeTimeout = 5 * time.Second

	// queryInfoBuffer is the output buffer for the fixed-size info
	// classes the client asks for.
	queryInfoBuffer = 1024
)

// Access masks and share mode for the opens the client makes: read-only,
// enforced in one place.
const (
	statAccess = wire.AccessReadAttributes | wire.AccessSynchronize
	openAccess = wire.AccessReadData | wire.AccessReadAttributes | wire.AccessSynchronize
	listAccess = wire.AccessListDirectory | wire.AccessReadAttributes | wire.AccessSynchronize
	shareAll   = wire.ShareRead | wire.ShareWrite | wire.ShareDelete
)

// ErrTooManyEntries means a directory listing passed Config.MaxEntries.
var ErrTooManyEntries = errors.New("smb: directory has too many entries")

// ErrSymlinkLoop means a path crossed more than MaxSymlinkHops links.
var ErrSymlinkLoop = errors.New("smb: too many levels of symbolic links")

// ErrSymlinkEscapes means a link points outside the share, or to an
// absolute path, which the client does not follow.
var ErrSymlinkEscapes = errors.New("smb: symbolic link points outside the share")

// Info describes a file: what the CREATE response reports plus its file
// id.
type Info struct {
	wire.FileTimes

	// FileID is the 64-bit file id, 0 when the server has none.
	FileID uint64

	// ReparseTag is set for reparse points seen in a listing.
	ReparseTag uint32
}

// IsDir reports whether the file is a directory.
func (i *Info) IsDir() bool { return i.Attributes&wire.AttrDirectory != 0 }

// Config configures a Client. Zero fields take their defaults.
type Config struct {
	// DirBuffer is the QUERY_DIRECTORY output buffer size in bytes.
	// Default 64 KiB.
	DirBuffer uint32

	// ReadSize is the largest READ in bytes. Default 1 MiB.
	ReadSize uint32

	// Pipeline is the number of READs one ReadAt keeps in flight.
	// Default 32.
	Pipeline int

	// MaxEntries bounds the entries of one listing; a longer one fails
	// with ErrTooManyEntries. Default 100000.
	MaxEntries int

	// Log receives Debug records.
	Log logx.Logger
}

// Client runs file operations on one tree.
type Client struct {
	tree     *session.Tree
	log      logx.Logger
	serial   uint32
	dirBuf   uint32
	chunk    int
	pipeline int
	maxEnts  int
}

// New returns a Client on tree. The server's limits lower the sizes in
// cfg; without multi-credit support no request carries more than 64 KiB.
// New reads the volume serial number, which file ids are qualified with,
// in one compound round trip.
func New(ctx context.Context, tree *session.Tree, cfg Config) (*Client, error) {
	if cfg.DirBuffer == 0 {
		cfg.DirBuffer = defaultDirBuffer
	}
	if cfg.ReadSize == 0 {
		cfg.ReadSize = defaultReadSize
	}
	if cfg.Pipeline <= 0 {
		cfg.Pipeline = defaultPipeline
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = defaultMaxEntries
	}
	conn := tree.Session().Conn()
	if !conn.MultiCredit() {
		cfg.ReadSize = min(cfg.ReadSize, singleCredit)
		cfg.DirBuffer = min(cfg.DirBuffer, singleCredit)
	}
	if n := conn.Negotiated(); n != nil {
		cfg.ReadSize = min(cfg.ReadSize, n.MaxReadSize)
		cfg.DirBuffer = min(cfg.DirBuffer, n.MaxTransactSize)
	}
	c := &Client{tree: tree, log: cfg.Log, dirBuf: cfg.DirBuffer, chunk: int(cfg.ReadSize), pipeline: cfg.Pipeline, maxEnts: cfg.MaxEntries}
	resps, err := tree.Compound(ctx,
		c.createReq("", statAccess, wire.OptDirectoryFile),
		c.queryInfoReq(wire.InfoFilesystem, wire.ClassFileFsVolumeInformation, wire.RelatedFileID),
		c.closeReq(wire.RelatedFileID),
	)
	if err != nil {
		return nil, err
	}
	if err := statusOf(wire.CmdCreate, resps[0]); err != nil {
		return nil, err
	}
	out, err := queryInfoData(resps[1])
	if err != nil {
		return nil, err
	}
	if c.serial, err = wire.ParseFsVolumeInformation(out); err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return c, nil
}

// VolumeSerial returns the share's volume serial number.
func (c *Client) VolumeSerial() uint32 { return c.serial }

// ReadChunk returns the largest READ the client sends.
func (c *Client) ReadChunk() int { return c.chunk }

func (c *Client) createReq(name string, access, options uint32) *session.Request {
	r := &wire.CreateRequest{
		DesiredAccess:     access,
		ShareAccess:       shareAll,
		CreateDisposition: wire.FileOpen,
		CreateOptions:     options,
		Name:              name,
	}
	return c.tree.Request(wire.CmdCreate, func(b []byte, base int) ([]byte, error) {
		return wire.AppendCreateRequest(b, base, r)
	})
}

func (c *Client) queryInfoReq(typ, class uint8, id wire.FileID) *session.Request {
	r := &wire.QueryInfoRequest{InfoType: typ, InfoClass: class, OutputBufferLength: queryInfoBuffer, FileID: id}
	return c.tree.Request(wire.CmdQueryInfo, func(b []byte, base int) ([]byte, error) {
		return wire.AppendQueryInfoRequest(b, base, r)
	})
}

func (c *Client) closeReq(id wire.FileID) *session.Request {
	return c.tree.Request(wire.CmdClose, func(b []byte, base int) ([]byte, error) {
		return wire.AppendCloseRequest(b, base, id, 0)
	})
}

func (c *Client) queryDirReq(id wire.FileID, flags uint8) *session.Request {
	r := &wire.QueryDirectoryRequest{
		InfoClass:          wire.ClassFileIDBothDirectoryInformation,
		Flags:              flags,
		FileID:             id,
		Pattern:            "*",
		OutputBufferLength: c.dirBuf,
	}
	req := c.tree.Request(wire.CmdQueryDirectory, func(b []byte, base int) ([]byte, error) {
		return wire.AppendQueryDirectoryRequest(b, base, r)
	})
	req.Size = c.dirBuf
	return req
}

// statusOf returns a *session.StatusError for a failed response.
func statusOf(cmd wire.Command, r *session.Response) error {
	if st := r.Header.Status; st != wire.StatusSuccess {
		return &session.StatusError{Command: cmd, Status: st}
	}
	return nil
}

func queryInfoData(r *session.Response) ([]byte, error) {
	// BUFFER_OVERFLOW still carries the fixed part the client reads.
	if st := r.Header.Status; st != wire.StatusSuccess && st != wire.StatusBufferOverflow {
		return nil, &session.StatusError{Command: wire.CmdQueryInfo, Status: st}
	}
	out, err := wire.DecodeQueryInfoResponse(r.Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return out, nil
}

// withLinks runs op on name (slash-separated, relative to the share, "."
// for the root) and follows symbolic links the server reports with
// STATUS_STOPPED_ON_SYMLINK. op returns the first response of its chain,
// which is the CREATE's. It returns the path op finally succeeded on.
func (c *Client) withLinks(name string, op func(wireName string) (*session.Response, error)) (string, error) {
	for range maxSymlinkHops + 1 {
		wn := wireName(name)
		resp, err := op(wn)
		if err != nil {
			return "", err
		}
		if resp.Header.Status != wire.StatusStoppedOnSymlink {
			return name, nil
		}
		next, err := followLink(wn, resp)
		if err != nil {
			return "", err
		}
		c.log.Debug(context.Background(), "smb following symbolic link", slog.String(logx.KeyPath, name), slog.String("target", next))
		name = next
	}
	return "", ErrSymlinkLoop
}

// followLink computes the path to open after a symlink error on wn
// (MS-SMB2 section 2.2.2.2.1.1).
func followLink(wn string, resp *session.Response) (string, error) {
	er, err := wire.DecodeErrorResponse(resp.Msg)
	if err != nil {
		return "", fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	sl, err := wire.ParseSymlinkError(er.Data)
	if err != nil {
		return "", fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	if !sl.Relative {
		return "", ErrSymlinkEscapes
	}
	u := wire.AppendUTF16(nil, wn)
	if sl.UnparsedPathLength%2 != 0 || sl.UnparsedPathLength > len(u) {
		return "", fmt.Errorf("%w: UnparsedPathLength %d for a %d-byte path", session.ErrProtocol, sl.UnparsedPathLength, len(u))
	}
	parsed, err := wire.DecodeUTF16(u[:len(u)-sl.UnparsedPathLength])
	if err != nil {
		return "", fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	rest := wn[len(parsed):]
	if rest != "" && !strings.HasPrefix(rest, `\`) {
		return "", fmt.Errorf("%w: unparsed path %q does not start at a separator", session.ErrProtocol, rest)
	}
	// parsed ends with the link's own name; the substitute replaces it.
	dir := ""
	if i := strings.LastIndexByte(parsed, '\\'); i >= 0 {
		dir = parsed[:i]
	}
	joined := strings.ReplaceAll(dir+`\`+sl.Substitute+rest, `\`, "/")
	return cleanInShare(joined)
}

// cleanInShare resolves "." and ".." in a slash-separated path and fails
// if the result would leave the share root.
func cleanInShare(p string) (string, error) {
	var out []string
	for e := range strings.SplitSeq(p, "/") {
		switch e {
		case "", ".":
		case "..":
			if len(out) == 0 {
				return "", ErrSymlinkEscapes
			}
			out = out[:len(out)-1]
		default:
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return ".", nil
	}
	return path.Join(out...), nil
}

// wireName converts a valid io/fs path to the form CREATE takes:
// backslash separators, "" for the root.
func wireName(name string) string {
	if name == "." {
		return ""
	}
	return strings.ReplaceAll(name, "/", `\`)
}

// Stat returns the attributes of name, following symbolic links, in one
// compound round trip per link crossed (CREATE, QUERY_INFO, CLOSE).
func (c *Client) Stat(ctx context.Context, name string) (*Info, error) {
	var info *Info
	_, err := c.withLinks(name, func(wn string) (*session.Response, error) {
		resps, err := c.tree.Compound(ctx,
			c.createReq(wn, statAccess, 0),
			c.queryInfoReq(wire.InfoFile, wire.ClassFileInternalInformation, wire.RelatedFileID),
			c.closeReq(wire.RelatedFileID),
		)
		if err != nil {
			return nil, err
		}
		if st := resps[0].Header.Status; st == wire.StatusStoppedOnSymlink {
			return resps[0], nil
		}
		if info, err = createdInfo(resps[0], resps[1]); err != nil {
			return nil, err
		}
		return resps[0], nil
	})
	return info, err
}

// createdInfo builds an Info from a CREATE response and the response to
// the FileInternalInformation query compounded with it.
func createdInfo(create, query *session.Response) (*Info, error) {
	if err := statusOf(wire.CmdCreate, create); err != nil {
		return nil, err
	}
	cr, err := wire.DecodeCreateResponse(create.Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	out, err := queryInfoData(query)
	if err != nil {
		return nil, err
	}
	id, err := wire.ParseInternalInformation(out)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return &Info{FileTimes: cr.FileTimes, FileID: id}, nil
}

// Handle is an open file or directory.
type Handle struct {
	ID   wire.FileID
	Info Info

	// Path is the path that was opened, after following links.
	Path string
}

// Open opens name for reading (files) or listing (directories),
// following symbolic links. The CREATE and the file id query share one
// round trip.
func (c *Client) Open(ctx context.Context, name string) (*Handle, error) {
	var h *Handle
	final, err := c.withLinks(name, func(wn string) (*session.Response, error) {
		resps, err := c.tree.Compound(ctx,
			c.createReq(wn, openAccess, 0),
			c.queryInfoReq(wire.InfoFile, wire.ClassFileInternalInformation, wire.RelatedFileID),
		)
		if err != nil {
			return nil, err
		}
		if resps[0].Header.Status == wire.StatusStoppedOnSymlink {
			return resps[0], nil
		}
		info, err := createdInfo(resps[0], resps[1])
		if err != nil {
			if resps[0].Header.Status == wire.StatusSuccess {
				// The file is open but unusable; close it.
				if cr, derr := wire.DecodeCreateResponse(resps[0].Msg); derr == nil {
					c.closeDetached(cr.FileID)
				}
			}
			return nil, err
		}
		cr, _ := wire.DecodeCreateResponse(resps[0].Msg)
		h = &Handle{ID: cr.FileID, Info: *info}
		return resps[0], nil
	})
	if err != nil {
		return nil, err
	}
	h.Path = final
	return h, nil
}

// Close closes h and waits for the server.
func (c *Client) Close(ctx context.Context, h *Handle) error {
	resps, err := c.tree.Compound(ctx, c.closeReq(h.ID))
	if err != nil {
		return err
	}
	return statusOf(wire.CmdClose, resps[0])
}

// CloseDetached sends CLOSE for h without waiting for the server's answer,
// which the session drops when it arrives (a failure is logged at Debug).
// The send itself is bounded by closeTimeout.
func (c *Client) CloseDetached(h *Handle) {
	c.closeDetached(h.ID)
}

func (c *Client) closeDetached(id wire.FileID) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := c.tree.Post(ctx, c.closeReq(id)); err != nil {
		c.log.Debug(ctx, "smb close not sent", slog.Any(logx.KeyErr, err))
	}
}

// ReadDir returns the next batch of entries of the open directory h,
// without "." and "..". restart starts the listing over. It returns
// io.EOF when there are no more entries.
func (c *Client) ReadDir(ctx context.Context, h *Handle, restart bool) ([]wire.DirEntry, error) {
	var flags uint8
	if restart {
		flags = wire.QueryRestartScans
	}
	resps, err := c.tree.Compound(ctx, c.queryDirReq(h.ID, flags))
	if err != nil {
		return nil, err
	}
	return c.dirEntries(resps[0])
}

func (c *Client) dirEntries(r *session.Response) ([]wire.DirEntry, error) {
	switch r.Header.Status {
	case wire.StatusNoMoreFiles:
		return nil, io.EOF
	case wire.StatusSuccess:
	default:
		return nil, &session.StatusError{Command: wire.CmdQueryDirectory, Status: r.Header.Status}
	}
	buf, err := wire.DecodeQueryDirectoryResponse(r.Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	if len(buf) == 0 {
		return nil, io.EOF
	}
	var out []wire.DirEntry
	err = wire.ParseDirectory(buf, func(e *wire.DirEntry) {
		if e.Name == "." || e.Name == ".." {
			return
		}
		if strings.ContainsAny(e.Name, "/\\\x00") || e.Name == "" {
			c.log.Debug(context.Background(), "smb listing entry skipped", slog.String("name", e.Name))
			return
		}
		out = append(out, *e)
	}, func(err error) {
		c.log.Debug(context.Background(), "smb listing entry skipped", slog.Any(logx.KeyErr, err))
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return out, nil
}

// ListOpen returns every entry of the open directory h, starting the
// listing over, so that it can be repeated on a new handle.
func (c *Client) ListOpen(ctx context.Context, h *Handle) ([]wire.DirEntry, error) {
	var out []wire.DirEntry
	for restart := true; ; restart = false {
		batch, err := c.ReadDir(ctx, h, restart)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if out, err = c.add(out, batch, err); err != nil {
			return nil, err
		}
	}
}

// add appends a batch to a listing, failing when err is set or the
// listing passes the entry limit.
func (c *Client) add(out, batch []wire.DirEntry, err error) ([]wire.DirEntry, error) {
	if err != nil {
		return nil, err
	}
	if len(out)+len(batch) > c.maxEnts {
		return nil, fmt.Errorf("%w: more than %d", ErrTooManyEntries, c.maxEnts)
	}
	return append(out, batch...), nil
}

// List returns the entries of directory name, following symbolic links
// in the path. The CREATE and two QUERY_DIRECTORY requests share one
// round trip: when the second one reports STATUS_NO_MORE_FILES, a
// directory that fits in one buffer needs no more. Further pages use the
// same handle. The CLOSE is sent without waiting for it.
func (c *Client) List(ctx context.Context, name string) ([]wire.DirEntry, error) {
	var (
		out []wire.DirEntry
		id  wire.FileID
	)
	opened := false
	_, err := c.withLinks(name, func(wn string) (*session.Response, error) {
		resps, err := c.tree.Compound(ctx,
			c.createReq(wn, listAccess, wire.OptDirectoryFile),
			c.queryDirReq(wire.RelatedFileID, wire.QueryRestartScans),
			c.queryDirReq(wire.RelatedFileID, 0),
		)
		if err != nil {
			return nil, err
		}
		if resps[0].Header.Status == wire.StatusStoppedOnSymlink {
			return resps[0], nil
		}
		if err := statusOf(wire.CmdCreate, resps[0]); err != nil {
			return nil, err
		}
		cr, err := wire.DecodeCreateResponse(resps[0].Msg)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", session.ErrProtocol, err)
		}
		id, opened = cr.FileID, true
		for _, r := range resps[1:] {
			batch, err := c.dirEntries(r)
			if errors.Is(err, io.EOF) {
				return resps[0], nil
			}
			if out, err = c.add(out, batch, err); err != nil {
				return nil, err
			}
		}
		for {
			batch, err := c.ReadDir(ctx, &Handle{ID: id}, false)
			if errors.Is(err, io.EOF) {
				return resps[0], nil
			}
			if out, err = c.add(out, batch, err); err != nil {
				return nil, err
			}
		}
	})
	if opened {
		c.closeDetached(id)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}
