package v4

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"sync"

	"personal/fs/nfs/internal/nfs4"
	"personal/fs/nfs/internal/proto"
)

// anonymous is the all-zero stateid that permits stateless reads.
var anonymous nfs4.Stateid4

// toAttr converts decoded attributes. Only the permission bits of the mode
// are kept; the FS layer adds the type bits.
func toAttr(a *nfs4.Attrs) proto.Attr {
	out := proto.Attr{
		Size:   a.Size,
		FileID: a.FileID,
		NLink:  a.NumLinks,
		Owner:  a.Owner,
		Group:  a.OwnerGroup,
		FSID:   [2]uint64{a.FSID.Major, a.FSID.Minor},
		Change: a.Change,
		Mode:   fs.FileMode(a.Mode & 0o777),
	}
	if a.Mode&0o4000 != 0 {
		out.Mode |= fs.ModeSetuid
	}
	if a.Mode&0o2000 != 0 {
		out.Mode |= fs.ModeSetgid
	}
	if a.Mode&0o1000 != 0 {
		out.Mode |= fs.ModeSticky
	}
	switch a.Type {
	case nfs4.NF4REG:
		out.Type = proto.TypeRegular
	case nfs4.NF4DIR:
		out.Type = proto.TypeDir
	case nfs4.NF4LNK:
		out.Type = proto.TypeSymlink
	default:
		out.Type = proto.TypeOther
	}
	if a.Has(nfs4.FATTR4_TIME_ACCESS) {
		out.ATime = a.TimeAccess
	}
	if a.Has(nfs4.FATTR4_TIME_MODIFY) {
		out.MTime = a.TimeModify
	}
	if a.Has(nfs4.FATTR4_TIME_METADATA) {
		out.CTime = a.TimeMetadata
	}
	return out
}

// LookupPath implements [proto.Backend]. It resolves up to lookupChunk names
// per COMPOUND (PUTFH, then LOOKUP, GETFH and GETATTR for each name).
func (c *Client) LookupPath(ctx context.Context, dir proto.Handle, names []string) ([]proto.Entry, error) {
	for _, n := range names {
		if err := nfs4.ValidName(n); err != nil {
			return nil, fmt.Errorf("v4: %w: %w", fs.ErrInvalid, err)
		}
	}
	var out []proto.Entry
	for len(names) > 0 {
		chunk := names[:min(len(names), c.chunk)]
		ents, err := c.lookupChunk(ctx, dir, chunk)
		out = append(out, ents...)
		if err != nil {
			return out, err
		}
		dir = ents[len(ents)-1].Handle
		names = names[len(chunk):]
	}
	return out, nil
}

func (c *Client) lookupChunk(ctx context.Context, dir proto.Handle, names []string) ([]proto.Entry, error) {
	cp := new(nfs4.Compound).Grow(1 + 3*len(names)).PutFH(dir)
	for _, n := range names {
		cp.Lookup(n).GetFH().GetAttr(entryAttrs)
	}
	res, err := c.do(ctx, cp)
	if err != nil {
		return nil, err
	}
	var out []proto.Entry
	parent := dir
	for i, name := range names {
		base := 1 + 3*i
		if err := res.OpStatus(base, nfs4.OP_LOOKUP); err != nil {
			return out, c.statusError(err, name)
		}
		fh, err := res.GetFH(base + 1)
		if err != nil {
			return out, c.statusError(err, name)
		}
		raw, err := res.GetAttr(base + 2)
		if err != nil {
			return out, c.statusError(err, name)
		}
		a, err := nfs4.DecodeAttrs(raw)
		if err != nil {
			return out, fmt.Errorf("v4: lookup %q: %w", name, err)
		}
		out = append(out, proto.Entry{Name: name, Handle: fh, Attr: toAttr(a)})
		c.names.put(parent, name, fh)
		parent = fh
	}
	if err := res.OpStatus(0, nfs4.OP_PUTFH); err != nil {
		return nil, c.statusError(err, "")
	}
	return out, nil
}

// GetAttr implements [proto.Backend].
func (c *Client) GetAttr(ctx context.Context, h proto.Handle) (proto.Attr, error) {
	res, err := c.do(ctx, new(nfs4.Compound).PutFH(h).GetAttr(entryAttrs))
	if err != nil {
		return proto.Attr{}, err
	}
	raw, err := res.GetAttr(1)
	if err != nil {
		return proto.Attr{}, c.statusError(err, "")
	}
	a, err := nfs4.DecodeAttrs(raw)
	if err != nil {
		return proto.Attr{}, fmt.Errorf("v4: getattr: %w", err)
	}
	return toAttr(a), nil
}

// maxSkippedPages bounds how many consecutive pages of nothing but invalid
// names ReadDir skips before it hands the empty page to the caller.
const maxSkippedPages = 8

// ReadDir implements [proto.Backend]. It drops entries a client must not
// act on: names that are empty, contain '/' or NUL, are "." or "..", or
// repeat a name earlier in the page. The cookie of a dropped last entry
// moves to the last kept one, so the caller resumes after the page.
func (c *Client) ReadDir(ctx context.Context, dir proto.Handle, cookie uint64, verf [8]byte, maxBytes uint32) ([]proto.DirEntry, [8]byte, bool, error) {
	maxBytes = min(max(maxBytes, 1024), c.maxDir)
	for range maxSkippedPages {
		ents, last, next, eof, err := c.readDirPage(ctx, dir, cookie, verf, maxBytes)
		if err != nil {
			return nil, verf, false, err
		}
		if len(ents) == 0 && !eof && last != cookie {
			// Only invalid names: ask for the next page here, since the
			// caller can tell this from a server that makes no progress.
			cookie, verf = last, next
			continue
		}
		if len(ents) > 0 {
			ents[len(ents)-1].Cookie = last
		}
		return ents, next, eof, nil
	}
	return nil, verf, false, fmt.Errorf("v4: readdir: %d pages without a valid name: %w", maxSkippedPages, io.ErrNoProgress)
}

// readDirPage reads one READDIR page. last is the cookie of the last entry
// the server sent, valid or not.
func (c *Client) readDirPage(ctx context.Context, dir proto.Handle, cookie uint64, verf [8]byte, maxBytes uint32) (ents []proto.DirEntry, last uint64, next [8]byte, eof bool, err error) {
	cp := new(nfs4.Compound).PutFH(dir).ReadDir(cookie, verf, maxBytes, maxBytes, dirAttrs)
	res, err := c.do(ctx, cp)
	if err != nil {
		return nil, 0, verf, false, err
	}
	ok, err := res.ReadDir(1)
	if err != nil {
		return nil, 0, verf, false, c.statusError(err, "")
	}
	last = cookie
	var names map[string]struct{}
	for e := ok.Reply.Entries; e != nil; e = e.Nextentry {
		last = uint64(e.Cookie)
		name := string(e.Name)
		if nfs4.ValidName(name) != nil {
			c.debug("nfs: readdir: dropping entry with an invalid name", "name", name)
			continue
		}
		if _, dup := names[name]; dup {
			c.debug("nfs: readdir: dropping repeated name", "name", name)
			continue
		}
		if names == nil {
			names = make(map[string]struct{})
		}
		names[name] = struct{}{}
		a, err := nfs4.DecodeAttrs(&e.Attrs)
		if err != nil {
			return nil, 0, verf, false, fmt.Errorf("v4: readdir entry %q: %w", name, err)
		}
		de := proto.DirEntry{Name: name, Cookie: last}
		if a.Has(nfs4.FATTR4_FILEHANDLE) {
			de.Handle = a.Filehandle
			c.names.put(dir, name, de.Handle)
		}
		if a.Has(nfs4.FATTR4_TYPE) && a.RdattrError == nfs4.NFS4_OK {
			at := toAttr(a)
			de.Attr = &at
		}
		ents = append(ents, de)
	}
	return ents, last, [8]byte(ok.Cookieverf), ok.Reply.Eof, nil
}

// debug logs at debug level when the client has a logger.
func (c *Client) debug(msg string, args ...any) {
	if c.cfg.Logger != nil {
		c.cfg.Logger.Debug(msg, args...)
	}
}

// ReadLink implements [proto.Backend].
func (c *Client) ReadLink(ctx context.Context, h proto.Handle) (string, error) {
	res, err := c.do(ctx, new(nfs4.Compound).PutFH(h).ReadLink())
	if err != nil {
		return "", err
	}
	target, err := res.ReadLink(1)
	if err != nil {
		return "", c.statusError(err, "")
	}
	return target, nil
}

// Read implements [proto.Backend] with the anonymous stateid. It asks for at
// most [Client.MaxRead] bytes; the server may return less.
func (c *Client) Read(ctx context.Context, h proto.Handle, off uint64, n uint32) ([]byte, bool, error) {
	return c.readWith(ctx, h, anonymous, off, n)
}

// readWith reads with the stateid st.
func (c *Client) readWith(ctx context.Context, h proto.Handle, st nfs4.Stateid4, off uint64, n uint32) ([]byte, bool, error) {
	n = min(n, c.maxRead)
	// An empty READ_PLUS answer is checked against READ: some servers
	// answer a stateless READ_PLUS with an empty data segment and EOF for
	// a file that has content.
	verify := false
	if c.minor >= 2 && n > 0 && !c.noReadPlus.Load() {
		if data, eof, ok, err := c.readPlus(ctx, h, st, off, n); ok {
			if err != nil || len(data) > 0 {
				return data, eof, err
			}
			verify = true
		}
	}
	res, err := c.do(ctx, new(nfs4.Compound).PutFH(h).Read(st, off, n))
	if err != nil {
		return nil, false, err
	}
	data, eof, err := res.Read(1)
	if err != nil {
		return nil, false, c.statusError(err, "")
	}
	if uint64(len(data)) > uint64(n) {
		return nil, false, fmt.Errorf("v4: read returned %d bytes, asked for %d", len(data), n)
	}
	if verify && len(data) > 0 {
		c.noReadPlus.Store(true)
		if c.cfg.Logger != nil {
			c.cfg.Logger.Warn("nfs: server answers READ_PLUS without data; using READ")
		}
	}
	return data, eof, nil
}

type statelessFile struct {
	c *Client
	h proto.Handle
}

// ReadAt implements [proto.OpenFile]. A request larger than one READ is
// split into [Client.MaxRead] pieces that are sent concurrently, at most
// Config.MaxInFlight at a time. The result covers the bytes up to the first
// piece that failed or hit the end of the file.
func (f *statelessFile) ReadAt(ctx context.Context, p []byte, off int64) (int, bool, error) {
	if off < 0 {
		return 0, false, fmt.Errorf("v4: negative offset: %w", fs.ErrInvalid)
	}
	rsize := int(f.c.maxRead)
	if len(p) <= rsize {
		return f.readFull(ctx, p, off)
	}
	type piece struct {
		n   int
		eof bool
		err error
	}
	pieces := make([]piece, (len(p)+rsize-1)/rsize)
	ctx, cancel := context.WithCancel(ctx)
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
		want := uint32(min(len(p)-n, int(f.c.maxRead)))                   //nolint:gosec // bounded by maxRead
		data, eof, err := f.c.Read(ctx, f.h, uint64(off)+uint64(n), want) //nolint:gosec // off >= 0
		if err != nil {
			return n, false, err
		}
		n += copy(p[n:], data)
		if eof {
			return n, true, nil
		}
		if len(data) == 0 {
			return n, false, fmt.Errorf("v4: read made no progress at offset %d: %w", off+int64(n), io.ErrNoProgress)
		}
	}
	return n, false, nil
}

// Close implements [proto.OpenFile].
func (f *statelessFile) Close(context.Context) error { return nil }
