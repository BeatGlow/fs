package v3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// maxSkippedPages bounds how many consecutive pages of nothing but invalid
// names ReadDir skips before it hands the empty page to the caller.
const maxSkippedPages = 8

// toAttr converts the attributes of an NFSv3 object. Only the permission
// bits of the mode are kept; the FS layer adds the type bits.
func toAttr(a *nfs3.Fattr3) proto.Attr {
	mode := uint32(a.Mode)
	out := proto.Attr{
		Size:   uint64(a.Size),
		FileID: uint64(a.Fileid),
		NLink:  uint32(a.Nlink),
		Owner:  strconv.FormatUint(uint64(a.Uid), 10),
		Group:  strconv.FormatUint(uint64(a.Gid), 10),
		ATime:  fromTime(a.Atime),
		MTime:  fromTime(a.Mtime),
		CTime:  fromTime(a.Ctime),
		FSID:   [2]uint64{uint64(a.Fsid), 0},
		// NFSv3 has no change attribute. The ctime changes whenever the
		// file's data or metadata does, so its seconds and nanoseconds
		// stand in for it.
		Change: uint64(a.Ctime.Seconds)<<32 | uint64(a.Ctime.Nseconds),
		Mode:   fs.FileMode(mode & 0o777),
	}
	if mode&0o4000 != 0 {
		out.Mode |= fs.ModeSetuid
	}
	if mode&0o2000 != 0 {
		out.Mode |= fs.ModeSetgid
	}
	if mode&0o1000 != 0 {
		out.Mode |= fs.ModeSticky
	}
	switch a.Type {
	case nfs3.NF3REG:
		out.Type = proto.TypeRegular
	case nfs3.NF3DIR:
		out.Type = proto.TypeDir
	case nfs3.NF3LNK:
		out.Type = proto.TypeSymlink
	default:
		out.Type = proto.TypeOther
	}
	return out
}

func fromTime(t nfs3.Nfstime3) time.Time {
	return time.Unix(int64(t.Seconds), int64(t.Nseconds))
}

// checkHandle rejects an empty handle and one longer than NFS3_FHSIZE.
func checkHandle(h proto.Handle) error {
	if len(h) == 0 || len(h) > nfs3.MaxHandle {
		return fmt.Errorf("v3: file handle of %d bytes: %w", len(h), fs.ErrInvalid)
	}
	return nil
}

// LookupPath implements [proto.Backend]. NFSv3 has no compound request, so it
// sends one LOOKUP per name, and a GETATTR for an object whose LOOKUP reply
// carried no attributes.
//
// Below the pseudo root of a server that lists its exports, names are
// resolved against the synthetic tree until one names an export, which is
// mounted on first use.
func (c *Client) LookupPath(ctx context.Context, dir proto.Handle, names []string) ([]proto.Entry, error) {
	pn := c.pseudoNode(dir)
	if pn == nil {
		if err := checkHandle(dir); err != nil {
			return nil, err
		}
	}
	for _, n := range names {
		if err := nfs3.ValidName(n); err != nil {
			return nil, fmt.Errorf("v3: %w: %w", fs.ErrInvalid, err)
		}
	}
	dir, pn, err := c.target(ctx, dir)
	if err != nil {
		return nil, err
	}
	out := make([]proto.Entry, 0, len(names))
	for _, name := range names {
		var e proto.Entry
		var err error
		if pn != nil {
			e, pn, err = c.lookupPseudo(ctx, pn, name)
		} else {
			e, err = c.lookup(ctx, dir, name)
		}
		if err != nil {
			return out, err
		}
		out = append(out, e)
		dir = e.Handle
	}
	return out, nil
}

func (c *Client) lookup(ctx context.Context, dir proto.Handle, name string) (proto.Entry, error) {
	var res *nfs3.LookupResult
	err := c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		res, err = nfs3.Lookup(ctx, rpc, dir, name)
		return err
	})
	if err != nil {
		return proto.Entry{}, c.opError("LOOKUP", name, err)
	}
	h := bytes.Clone(res.Handle)
	if res.Attr != nil {
		return proto.Entry{Name: name, Handle: h, Attr: toAttr(res.Attr)}, nil
	}
	attr, err := c.GetAttr(ctx, h)
	if err != nil {
		return proto.Entry{}, err
	}
	return proto.Entry{Name: name, Handle: h, Attr: attr}, nil
}

// GetAttr implements [proto.Backend].
func (c *Client) GetAttr(ctx context.Context, h proto.Handle) (proto.Attr, error) {
	h, n, err := c.target(ctx, h)
	if err != nil {
		return proto.Attr{}, err
	}
	if n != nil {
		return c.pseudo.attr(n), nil
	}
	if err := checkHandle(h); err != nil {
		return proto.Attr{}, err
	}
	var fa *nfs3.Fattr3
	err = c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		fa, err = nfs3.Getattr(ctx, rpc, h)
		return err
	})
	if err != nil {
		return proto.Attr{}, c.opError("GETATTR", "", err)
	}
	return toAttr(fa), nil
}

// ReadLink implements [proto.Backend].
func (c *Client) ReadLink(ctx context.Context, h proto.Handle) (string, error) {
	h, n, err := c.target(ctx, h)
	if err != nil {
		return "", err
	}
	if n != nil {
		return "", pseudoError("READLINK", proto.StatusInval, "NFS3ERR_INVAL")
	}
	if err := checkHandle(h); err != nil {
		return "", err
	}
	var target string
	err = c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		target, err = nfs3.Readlink(ctx, rpc, h)
		return err
	})
	if err != nil {
		return "", c.opError("READLINK", "", err)
	}
	return target, nil
}

// Read implements [proto.Backend]. It asks for at most [Client.MaxRead] bytes;
// the server may return less. The data may share memory with the reply, which
// nothing else uses.
func (c *Client) Read(ctx context.Context, h proto.Handle, off uint64, n uint32) ([]byte, bool, error) {
	h, pn, err := c.target(ctx, h)
	if err != nil {
		return nil, false, err
	}
	if pn != nil {
		return nil, false, pseudoError("READ", proto.StatusIsDir, "NFS3ERR_ISDIR")
	}
	if err := checkHandle(h); err != nil {
		return nil, false, err
	}
	n = min(n, c.maxRead.Load())
	if n == 0 {
		return nil, false, nil
	}
	var res *nfs3.ReadResult
	err = c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		res, err = nfs3.Read(ctx, rpc, h, off, n)
		return err
	})
	if err != nil {
		return nil, false, c.opError("READ", "", err)
	}
	return res.Data, res.EOF, nil
}

// ReadDir implements [proto.Backend]. In the pseudo root it lists the names
// of the synthetic tree in one page. Otherwise it uses READDIRPLUS, so entries carry
// attributes and handles when the server sends them. A server that answers
// NFS3ERR_NOTSUPP gets READDIR for the rest of the client's life; those
// entries have no attributes and no handle.
//
// ReadDir drops entries a client must not act on: ".", "..", names that are
// empty or contain '/' or NUL, and names that repeat one earlier in the page.
// The cookie of a dropped last entry moves to the last kept one, so the
// caller resumes after the page. NFS3ERR_BAD_COOKIE, which a server also
// uses for a verifier it no longer accepts, is returned as a
// [*proto.StatusError] with status [proto.StatusBadCookie].
func (c *Client) ReadDir(ctx context.Context, dir proto.Handle, cookie uint64, verf [8]byte, maxBytes uint32) ([]proto.DirEntry, [8]byte, bool, error) {
	dir, n, err := c.target(ctx, dir)
	if err != nil {
		return nil, verf, false, err
	}
	if n != nil {
		return c.pseudo.readDir(n, cookie), [8]byte{}, true, nil
	}
	if err := checkHandle(dir); err != nil {
		return nil, verf, false, err
	}
	maxBytes = min(max(maxBytes, 1024), c.maxDir.Load())
	for range maxSkippedPages {
		ents, last, next, eof, err := c.readDirPage(ctx, dir, cookie, verf, maxBytes)
		if err != nil {
			return nil, verf, false, err
		}
		if len(ents) == 0 && !eof && last != cookie {
			// Only dropped names: ask for the next page here, since the
			// caller can tell this from a server that makes no progress.
			cookie, verf = last, next
			continue
		}
		if len(ents) > 0 {
			ents[len(ents)-1].Cookie = last
		}
		return ents, next, eof, nil
	}
	return nil, verf, false, fmt.Errorf("v3: readdir: %d pages without a valid name: %w", maxSkippedPages, io.ErrNoProgress)
}

// fetchDir sends one READDIRPLUS, or READDIR once the server has refused
// READDIRPLUS.
func (c *Client) fetchDir(ctx context.Context, dir proto.Handle, cookie uint64, verf [8]byte, maxBytes uint32) (*nfs3.DirPage, error) {
	var page *nfs3.DirPage
	if !c.noPlus.Load() {
		err := c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
			page, err = nfs3.Readdirplus(ctx, rpc, dir, cookie, verf, maxBytes, maxBytes)
			return err
		})
		if err == nil {
			return page, nil
		}
		if !isStatus(err, nfs3.NFS3ERR_NOTSUPP) {
			return nil, c.opError("READDIRPLUS", "", err)
		}
		c.noPlus.Store(true)
		c.cfg.Logger.Debug(ctx, "nfs: server does not support READDIRPLUS; using READDIR",
			slog.String(logx.KeyHost, c.cfg.Addr), slog.String(logx.KeyVersion, version))
	}
	err := c.do(ctx, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		page, err = nfs3.Readdir(ctx, rpc, dir, cookie, verf, maxBytes)
		return err
	})
	if err != nil {
		return nil, c.opError("READDIR", "", err)
	}
	return page, nil
}

// readDirPage reads one page. last is the cookie of the last entry the
// server sent, kept or not.
func (c *Client) readDirPage(ctx context.Context, dir proto.Handle, cookie uint64, verf [8]byte, maxBytes uint32) (ents []proto.DirEntry, last uint64, next [8]byte, eof bool, err error) {
	page, err := c.fetchDir(ctx, dir, cookie, verf, maxBytes)
	if err != nil {
		return nil, 0, verf, false, err
	}
	last = cookie
	var names map[string]struct{}
	for _, e := range page.Entries {
		last = e.Cookie
		if e.Name == "." || e.Name == ".." || nfs3.ValidName(e.Name) != nil {
			continue
		}
		if _, dup := names[e.Name]; dup {
			c.cfg.Logger.Debug(ctx, "nfs: readdir: dropping repeated name", slog.String("name", e.Name))
			continue
		}
		if names == nil {
			names = make(map[string]struct{})
		}
		names[e.Name] = struct{}{}
		de := proto.DirEntry{Name: e.Name, Cookie: e.Cookie, Handle: bytes.Clone(e.Handle)}
		if e.Attr != nil {
			a := toAttr(e.Attr)
			de.Attr = &a
		}
		ents = append(ents, de)
	}
	return ents, last, page.Verf, page.EOF, nil
}

// isStatus reports whether err is the server status st.
func isStatus(err error, st nfs3.Nfsstat3) bool {
	var ne *nfs3.Error
	return errors.As(err, &ne) && ne.Status == st
}

type statelessFile struct {
	c *Client
	h proto.Handle
}

// Open implements [proto.Backend]. NFSv3 has no open: the file is a handle
// that reads go to directly, and it holds nothing on the server.
func (c *Client) Open(ctx context.Context, h proto.Handle) (proto.OpenFile, error) {
	h, n, err := c.target(ctx, h)
	if err != nil {
		return nil, err
	}
	if n != nil {
		return nil, pseudoError("OPEN", proto.StatusIsDir, "NFS3ERR_ISDIR")
	}
	if err := checkHandle(h); err != nil {
		return nil, err
	}
	return &statelessFile{c: c, h: bytes.Clone(h)}, nil
}

// ReadAt implements [proto.OpenFile]. A request larger than one READ is
// split into [Client.MaxRead] pieces that are sent concurrently, at most
// Config.MaxInFlight at a time. The result covers the bytes up to the first
// piece that failed or hit the end of the file.
func (f *statelessFile) ReadAt(ctx context.Context, p []byte, off int64) (int, bool, error) {
	if off < 0 {
		return 0, false, fmt.Errorf("v3: negative offset: %w", fs.ErrInvalid)
	}
	rsize := int(f.c.maxRead.Load())
	if len(p) <= rsize {
		return f.readFull(ctx, p, off)
	}
	type piece struct {
		n   int
		eof bool
		err error
	}
	pieces := make([]piece, (len(p)+rsize-1)/rsize)
	ctx, cancel := context.WithCancel(ctxOrBackground(ctx))
	defer cancel()
	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	sem := make(chan struct{}, f.c.inFlight())
	for i := range pieces {
		lo, hi := i*rsize, min((i+1)*rsize, len(p))
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			once.Do(func() { firstErr = ctx.Err() })
			pieces[i].err = ctx.Err()
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			n, eof, err := f.readFull(ctx, p[lo:hi], off+int64(lo))
			pieces[i] = piece{n, eof, err}
			if err != nil {
				once.Do(func() { firstErr = err; cancel() })
			}
		})
	}
	wg.Wait()
	total := 0
	for _, pc := range pieces {
		total += pc.n
		if pc.err != nil {
			return total, false, firstErr
		}
		if pc.eof {
			return total, true, nil
		}
	}
	return total, false, nil
}

// readFull fills p with sequential READs, stopping early at the end of the
// file.
func (f *statelessFile) readFull(ctx context.Context, p []byte, off int64) (int, bool, error) {
	n := 0
	for n < len(p) {
		want := uint32(min(len(p)-n, int(f.c.maxRead.Load())))            //nolint:gosec // bounded by maxRead
		data, eof, err := f.c.Read(ctx, f.h, uint64(off)+uint64(n), want) //nolint:gosec // off >= 0
		if err != nil {
			return n, false, err
		}
		n += copy(p[n:], data)
		if eof {
			return n, true, nil
		}
		if len(data) == 0 {
			return n, false, fmt.Errorf("v3: read made no progress at offset %d: %w", off+int64(n), io.ErrNoProgress)
		}
	}
	return n, false, nil
}

// Close implements [proto.OpenFile].
func (f *statelessFile) Close(context.Context) error { return nil }

// ctxOrBackground returns ctx, or [context.Background] for a nil ctx, which
// means no cancellation and no deadline.
func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
