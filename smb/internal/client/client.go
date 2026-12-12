package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path"
	"strings"
	"time"
	"unicode/utf8"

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

	// DefaultMaxListBytes bounds the memory one listing holds when
	// Config.MaxListBytes is 0: 16 MiB, counted as the bytes of each
	// name plus entryOverhead per entry. It is sized for small devices.
	// 100000 entries with names of 30 bytes fit; a server that sends the
	// longest names (765 bytes in UTF-8) reaches it after some 18000.
	DefaultMaxListBytes = 16 << 20

	// entryOverhead is what one listed entry costs besides its name: the
	// decoded [wire.DirEntry] (88 bytes plus append slack, up to twice that
	// while a slice grows), the file info package smb builds from it (176
	// bytes) and the fs.DirEntry slot that holds it (16 bytes). That is
	// 280 to 370 bytes, rounded up to 384 so the budget is not undercounted.
	entryOverhead = 384

	// maxEmptyPages is how many QUERY_DIRECTORY pages in a row may succeed
	// without one usable entry. The first page of a listing often holds
	// only "." and ".."; a server that keeps sending such pages would
	// otherwise keep a listing going forever.
	maxEmptyPages = 8

	// closeTimeout bounds a CLOSE sent without the caller waiting.
	closeTimeout = 5 * time.Second

	// queryInfoBuffer is the output buffer for the fixed-size info
	// classes the client asks for.
	queryInfoBuffer = 1024

	// notifyBuffer is the largest CHANGE_NOTIFY output buffer the client
	// asks for. It holds the names of hundreds of changes, and the server
	// reports a rescan when more happen between two requests.
	notifyBuffer = 64 << 10
)

// Access masks and share mode for the opens the client makes: read-only,
// enforced in one place.
const (
	statAccess = wire.AccessReadAttributes | wire.AccessSynchronize
	openAccess = wire.AccessReadData | wire.AccessReadAttributes | wire.AccessSynchronize
	listAccess = wire.AccessListDirectory | wire.AccessReadAttributes | wire.AccessSynchronize
	shareAll   = wire.ShareRead | wire.ShareWrite | wire.ShareDelete
)

// ErrTooManyEntries means a directory listing passed Config.MaxEntries or
// Config.MaxListBytes.
var ErrTooManyEntries = errors.New("smb: directory has too many entries")

// ErrSymlinkLoop means a path crossed more than MaxSymlinkHops links.
var ErrSymlinkLoop = errors.New("smb: too many levels of symbolic links")

// ErrSymlinkEscapes means a link points outside the root it must stay in
// (see [Client.Stat]), or to an absolute path, which the client does not
// follow.
var ErrSymlinkEscapes = errors.New("smb: symbolic link points outside the file system root")

// ErrBadSymlink means a link's target is not a name the client would
// accept from a caller (see [ValidPath]).
var ErrBadSymlink = errors.New("smb: symbolic link target is not a valid path")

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

// Config configures a [Client]. Zero fields take their defaults.
type Config struct {
	// DirBuffer is the QUERY_DIRECTORY output buffer size in bytes.
	// Default 64 KiB.
	DirBuffer uint32

	// ReadSize is the largest READ in bytes. Default 1 MiB.
	ReadSize uint32

	// Pipeline is the number of READs one ReadAt keeps in flight.
	// Default 32.
	Pipeline int

	// MaxEntries bounds the entries the server may send for one listing,
	// "." and ".." and entries the client skips included; a longer one
	// fails with [ErrTooManyEntries]. Default 100000.
	MaxEntries int

	// MaxListBytes bounds the memory one listing holds, counted as the
	// bytes of each name plus a fixed overhead per entry; a larger one
	// fails with [ErrTooManyEntries]. Default [DefaultMaxListBytes].
	MaxListBytes int

	// Log receives Debug records.
	Log logx.Logger
}

// Client runs file operations on one tree.
type Client struct {
	tree      *session.Tree
	log       logx.Logger
	serial    uint32
	dirBuf    uint32
	chunk     int
	pipeline  int
	maxEnts   int
	maxBytes  int
	notifyBuf uint32
}

// New returns a [Client] on tree. The server's limits lower the sizes in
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
	if cfg.MaxListBytes <= 0 {
		cfg.MaxListBytes = DefaultMaxListBytes
	}
	conn := tree.Session().Conn()
	notifyBuf := uint32(notifyBuffer)
	if !conn.MultiCredit() {
		cfg.ReadSize = min(cfg.ReadSize, singleCredit)
		cfg.DirBuffer = min(cfg.DirBuffer, singleCredit)
	}
	if n := conn.Negotiated(); n != nil {
		cfg.ReadSize = min(cfg.ReadSize, n.MaxReadSize)
		cfg.DirBuffer = min(cfg.DirBuffer, n.MaxTransactSize)
		notifyBuf = min(notifyBuf, n.MaxTransactSize)
	}
	c := &Client{tree: tree, log: cfg.Log, dirBuf: cfg.DirBuffer, chunk: int(cfg.ReadSize), pipeline: cfg.Pipeline, maxEnts: cfg.MaxEntries, maxBytes: cfg.MaxListBytes, notifyBuf: notifyBuf}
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

// statusOf returns a [*session.StatusError] for a failed response.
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

// ValidPath reports whether name is a path the client sends: a valid
// [io/fs] path in UTF-8 without characters SMB cannot carry in a name
// (backslash, colon, NUL). A colon would name an alternate data stream.
// Package smb checks caller paths with it, and the client checks every
// symbolic link target the same way.
func ValidPath(name string) bool {
	return fs.ValidPath(name) && utf8.ValidString(name) && !strings.ContainsAny(name, "\\:\x00")
}

// linkTargetChars are characters a link target must not hold besides those
// ValidPath rejects: the wildcards of a directory query, which no server
// stores in a name.
const linkTargetChars = `*?"<>|`

// withLinks runs op on name (slash-separated, relative to the share, "."
// for the root) and follows symbolic links the server reports with
// STATUS_STOPPED_ON_SYMLINK. op returns the first response of its chain,
// which is the CREATE's. It returns the path op finally succeeded on.
//
// root is the directory, relative to the share, that name lies in and
// that links must not leave: the file system root of package smb. A link
// below root must resolve to root or a path below it. A link that is root
// itself or one of its parents (the root path crosses a link) is followed
// within the share, and root moves to where it leads.
func (c *Client) withLinks(root, name string, op func(wireName string) (*session.Response, error)) (string, error) {
	for range maxSymlinkHops + 1 {
		wn := wireName(name)
		resp, err := op(wn)
		if err != nil {
			return "", err
		}
		if resp.Header.Status != wire.StatusStoppedOnSymlink {
			return name, nil
		}
		l, err := followLink(wn, resp)
		if err != nil {
			return "", err
		}
		if !ValidPath(l.next) || strings.ContainsAny(l.next, linkTargetChars) {
			return "", fmt.Errorf("%w: %q", ErrBadSymlink, l.next)
		}
		switch {
		case l.path != root && within(l.path, root):
			if !within(l.next, root) {
				return "", ErrSymlinkEscapes
			}
		case within(root, l.path):
			// root is l.path or below it: it now lies below the target.
			if root, err = cleanInShare(l.target + strings.TrimPrefix(root, l.path)); err != nil {
				return "", err
			}
		default:
			// A link outside root: name was not below root.
			return "", ErrSymlinkEscapes
		}
		c.log.Debug(context.Background(), "smb following symbolic link", slog.String(logx.KeyPath, name), slog.String("target", l.next))
		name = l.next
	}
	return "", ErrSymlinkLoop
}

// within reports whether p is dir or a path below it; both are clean
// slash-separated paths relative to the share. Names compare exactly: a
// server may treat case as significant.
func within(p, dir string) bool {
	return dir == "." || p == dir || strings.HasPrefix(p, dir+"/")
}

// resolvedLink is where a symbolic link leads.
type resolvedLink struct {
	// path is the link's own path.
	path string

	// target is the path the link stands for.
	target string

	// next is the path to open: target followed by what remained of the
	// path opened after the link.
	next string
}

// followLink computes the path to open after a symlink error on wn
// (MS-SMB2 section 2.2.2.2.1.1). All paths it returns are clean and
// inside the share.
func followLink(wn string, resp *session.Response) (resolvedLink, error) {
	er, err := wire.DecodeErrorResponse(resp.Msg)
	if err != nil {
		return resolvedLink{}, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	sl, err := wire.ParseSymlinkError(er.Data)
	if err != nil {
		return resolvedLink{}, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	if !sl.Relative {
		return resolvedLink{}, ErrSymlinkEscapes
	}
	u := wire.AppendUTF16(nil, wn)
	if sl.UnparsedPathLength%2 != 0 || sl.UnparsedPathLength > len(u) {
		return resolvedLink{}, fmt.Errorf("%w: UnparsedPathLength %d for a %d-byte path", session.ErrProtocol, sl.UnparsedPathLength, len(u))
	}
	parsed, err := wire.DecodeUTF16(u[:len(u)-sl.UnparsedPathLength])
	if err != nil {
		return resolvedLink{}, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	rest := wn[len(parsed):]
	if rest != "" && !strings.HasPrefix(rest, `\`) {
		return resolvedLink{}, fmt.Errorf("%w: unparsed path %q does not start at a separator", session.ErrProtocol, rest)
	}
	if parsed == "" {
		return resolvedLink{}, fmt.Errorf("%w: symbolic link error with no link in the path", session.ErrProtocol)
	}
	// parsed ends with the link's own name; the substitute replaces it.
	dir := ""
	if i := strings.LastIndexByte(parsed, '\\'); i >= 0 {
		dir = parsed[:i]
	}
	var l resolvedLink
	if l.path, err = cleanInShare(strings.ReplaceAll(parsed, `\`, "/")); err != nil {
		return resolvedLink{}, err
	}
	if l.target, err = cleanInShare(strings.ReplaceAll(dir+`\`+sl.Substitute, `\`, "/")); err != nil {
		return resolvedLink{}, err
	}
	if l.next, err = cleanInShare(l.target + strings.ReplaceAll(rest, `\`, "/")); err != nil {
		return resolvedLink{}, err
	}
	return l, nil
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

// wireName converts a valid [io/fs] path to the form CREATE takes:
// backslash separators, "" for the root.
func wireName(name string) string {
	if name == "." {
		return ""
	}
	return strings.ReplaceAll(name, "/", `\`)
}

// Stat returns the attributes of name, following symbolic links, in one
// compound round trip per link crossed (CREATE, QUERY_INFO, CLOSE). name is
// relative to the share and lies in root, the directory that links below
// it must not leave ("." for the whole share). A link that leaves root
// fails with [ErrSymlinkEscapes], one whose target is not a valid path with
// ErrBadSymlink. [Client.Open] and [Client.List] follow links the same way.
func (c *Client) Stat(ctx context.Context, root, name string) (*Info, error) {
	var info *Info
	_, err := c.withLinks(root, name, func(wn string) (*session.Response, error) {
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

// createdInfo builds an [Info] from a CREATE response and the response to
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

// Open opens name in root for reading (files) or listing (directories),
// following symbolic links as [Client.Stat] does. The CREATE and the file id
// query share one round trip.
func (c *Client) Open(ctx context.Context, root, name string) (*Handle, error) {
	var h *Handle
	final, err := c.withLinks(root, name, func(wn string) (*session.Response, error) {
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
// [io.EOF] when there are no more entries. A batch may be empty when the
// server sent only entries the client skips.
func (c *Client) ReadDir(ctx context.Context, h *Handle, restart bool) ([]wire.DirEntry, error) {
	r, err := c.queryDir(ctx, h.ID, restart)
	if err != nil {
		return nil, err
	}
	batch, _, err := c.dirEntries(r)
	return batch, err
}

func (c *Client) queryDir(ctx context.Context, id wire.FileID, restart bool) (*session.Response, error) {
	var flags uint8
	if restart {
		flags = wire.QueryRestartScans
	}
	resps, err := c.tree.Compound(ctx, c.queryDirReq(id, flags))
	if err != nil {
		return nil, err
	}
	return resps[0], nil
}

// dirEntries decodes one QUERY_DIRECTORY response. It returns the usable
// entries and how many entries the server sent in all, skipped ones
// included, or [io.EOF] at the end of the listing.
func (c *Client) dirEntries(r *session.Response) (out []wire.DirEntry, sent int, err error) {
	switch r.Header.Status {
	case wire.StatusNoMoreFiles:
		return nil, 0, io.EOF
	case wire.StatusSuccess:
	default:
		return nil, 0, &session.StatusError{Command: wire.CmdQueryDirectory, Status: r.Header.Status}
	}
	buf, err := wire.DecodeQueryDirectoryResponse(r.Msg)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	if len(buf) == 0 {
		return nil, 0, io.EOF
	}
	err = wire.ParseDirectory(buf, func(e *wire.DirEntry) {
		sent++
		if e.Name == "." || e.Name == ".." {
			return
		}
		if strings.ContainsAny(e.Name, "/\\\x00") || e.Name == "" {
			c.log.Debug(context.Background(), "smb listing entry skipped", slog.String("name", e.Name))
			return
		}
		out = append(out, *e)
	}, func(err error) {
		sent++
		c.log.Debug(context.Background(), "smb listing entry skipped", slog.Any(logx.KeyErr, err))
	})
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return out, sent, nil
}

// listing collects the pages of one directory listing within the limits
// of its [Client].
type listing struct {
	c   *Client
	out []wire.DirEntry

	// sent counts the entries the server sent, skipped ones included.
	sent int

	// size is the memory out holds: name bytes plus entryOverhead each.
	size int

	// empty counts the pages in a row that held no usable entry.
	empty int
}

// add adds the entries of one QUERY_DIRECTORY response. It returns [io.EOF]
// at the end of the listing, [ErrTooManyEntries] when the listing passes a
// limit, and an error matching [session.ErrProtocol] when the server keeps
// sending pages with nothing usable on them.
func (l *listing) add(r *session.Response) error {
	batch, sent, err := l.c.dirEntries(r)
	if err != nil {
		return err
	}
	// "." and ".." come on top of MaxEntries real entries.
	l.sent += sent
	if l.sent > l.c.maxEnts+2 {
		return fmt.Errorf("%w: the server sent more than %d", ErrTooManyEntries, l.c.maxEnts)
	}
	if len(batch) == 0 {
		l.empty++
		if l.empty >= maxEmptyPages {
			return fmt.Errorf("%w: %d directory pages in a row without a usable entry", session.ErrProtocol, l.empty)
		}
		return nil
	}
	l.empty = 0
	for i := range batch {
		l.size += len(batch[i].Name) + entryOverhead
	}
	if l.size > l.c.maxBytes {
		return fmt.Errorf("%w: the listing passed %d bytes", ErrTooManyEntries, l.c.maxBytes)
	}
	l.out = append(l.out, batch...)
	return nil
}

// ListOpen returns every entry of the open directory h, starting the
// listing over, so that it can be repeated on a new handle.
func (c *Client) ListOpen(ctx context.Context, h *Handle) ([]wire.DirEntry, error) {
	l := listing{c: c}
	for restart := true; ; restart = false {
		r, err := c.queryDir(ctx, h.ID, restart)
		if err != nil {
			return nil, err
		}
		if err := l.add(r); errors.Is(err, io.EOF) {
			return l.out, nil
		} else if err != nil {
			return nil, err
		}
	}
}

// List returns the entries of directory name in root, following symbolic
// links in the path as [Client.Stat] does. The CREATE and two QUERY_DIRECTORY
// requests share one round trip: when the second one reports
// STATUS_NO_MORE_FILES, a directory that fits in one buffer needs no more.
// Further pages use the same handle. The CLOSE is sent without waiting for
// it.
func (c *Client) List(ctx context.Context, root, name string) ([]wire.DirEntry, error) {
	var (
		l  listing
		id wire.FileID
	)
	opened := false
	_, err := c.withLinks(root, name, func(wn string) (*session.Response, error) {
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
		l = listing{c: c}
		for _, r := range resps[1:] {
			if err := l.add(r); errors.Is(err, io.EOF) {
				return resps[0], nil
			} else if err != nil {
				return nil, err
			}
		}
		for {
			r, err := c.queryDir(ctx, id, false)
			if err != nil {
				return nil, err
			}
			if err := l.add(r); errors.Is(err, io.EOF) {
				return resps[0], nil
			} else if err != nil {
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
	return l.out, nil
}
