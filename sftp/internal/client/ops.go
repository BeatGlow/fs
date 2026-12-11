package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// statusErr converts a STATUS reply to an error, or nil for OK.
func statusErr(op string, s *wire.StatusReply) error {
	if s.Code == wire.StatusOK {
		return nil
	}
	return &StatusError{Op: op, Code: s.Code, Message: s.Message}
}

// expect sends req and returns the reply if it has the wanted type. A STATUS
// reply becomes a [*StatusError] (an OK status where data was wanted is a
// protocol violation); any other type is [ErrProtocol].
func expect[T wire.Message](ctx context.Context, c *Client, op string, req wire.Message) (T, error) {
	var zero T
	msg, err := c.roundTrip(ctx, req)
	if err != nil {
		return zero, err
	}
	switch m := msg.(type) {
	case *wire.StatusReply:
		if err := statusErr(op, m); err != nil {
			return zero, err
		}
		return zero, fmt.Errorf("%w: %s: OK status where %T was expected", ErrProtocol, op, zero)
	case T:
		return m, nil
	}
	return zero, fmt.Errorf("%w: %s: unexpected %v reply", ErrProtocol, op, msg.Type())
}

// expectOK sends req and wants a STATUS reply with code OK.
func (c *Client) expectOK(ctx context.Context, op string, req wire.Message) error {
	msg, err := c.roundTrip(ctx, req)
	if err != nil {
		return err
	}
	s, ok := msg.(*wire.StatusReply)
	if !ok {
		return fmt.Errorf("%w: %s: unexpected %v reply", ErrProtocol, op, msg.Type())
	}
	return statusErr(op, s)
}

// Init performs the version handshake and, if the server announces
// limits@openssh.com, asks for its limits. It must be called once, before
// any other operation. A server that answers with a version other than 3
// gives [ErrVersion].
func (c *Client) Init(ctx context.Context) (*Info, error) {
	msg, err := c.roundTrip(ctx, &wire.Init{Version: wire.Version})
	if err != nil {
		return nil, fmt.Errorf("sftp init: %w", err)
	}
	v, ok := msg.(*wire.VersionReply)
	if !ok {
		return nil, fmt.Errorf("%w: init: unexpected %v reply", ErrProtocol, msg.Type())
	}
	if v.Version != wire.Version {
		return nil, fmt.Errorf("%w: server answered %d, need %d", ErrVersion, v.Version, wire.Version)
	}
	info := &Info{Version: v.Version, Extensions: make(map[string]string, len(v.Extensions))}
	for _, x := range v.Extensions {
		info.Extensions[x.Name] = x.Data
	}
	readCap := DefaultReadSize
	if _, ok := info.Extensions[wire.ExtLimits]; ok {
		readCap = c.cfg.MaxReadSize
		l, err := c.queryLimits(ctx)
		switch {
		case err == nil:
			info.Limits = l
			info.MaxOpenHandles = int(min(l.MaxOpenHandles, 1<<30)) //nolint:gosec // clamped
			if l.MaxRead >= minServerRead {
				readCap = int(min(uint64(readCap), l.MaxRead)) //nolint:gosec // readCap is positive
			}
			if l.MaxPacket >= minServerRead+dataOverhead {
				readCap = int(min(uint64(readCap), l.MaxPacket-dataOverhead)) //nolint:gosec // readCap is positive
			}
		case errors.Is(err, ErrProtocol) || isStatus(err):
			c.log.Debug(ctx, "sftp limits query refused", slog.Any(logx.KeyErr, err))
		default:
			return nil, err
		}
	}
	readCap = min(readCap, c.cfg.MaxReadSize, int(c.cfg.MaxPacket)-dataOverhead) //nolint:gosec // MaxPacket fits int
	readCap = max(readCap, 1)
	info.MaxRead = readCap
	c.maxRead.Store(int64(readCap))
	c.log.Debug(ctx, "sftp session ready",
		slog.Uint64(logx.KeyVersion, uint64(info.Version)), slog.Int("max_read", readCap))
	return info, nil
}

func isStatus(err error) bool {
	var se *StatusError
	return errors.As(err, &se)
}

func (c *Client) queryLimits(ctx context.Context) (*wire.ServerLimits, error) {
	r, err := expect[*wire.ExtendedReply](ctx, c, "limits", &wire.Extended{Name: wire.ExtLimits})
	if err != nil {
		return nil, err
	}
	l, err := wire.ParseServerLimits(r.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	return &l, nil
}

// onePath sends a request for one path and returns the single NAME entry.
func (c *Client) onePath(ctx context.Context, op string, kind wire.Type, p string) (string, error) {
	r, err := expect[*wire.NameReply](ctx, c, op, &wire.PathRequest{Kind: kind, Path: p})
	if err != nil {
		return "", err
	}
	if len(r.Entries) != 1 {
		return "", fmt.Errorf("%w: %s returned %d names", ErrProtocol, op, len(r.Entries))
	}
	return r.Entries[0].Filename, nil
}

// RealPath asks the server to canonicalize p.
func (c *Client) RealPath(ctx context.Context, p string) (string, error) {
	return c.onePath(ctx, "realpath", wire.TypeRealPath, p)
}

// ReadLink returns the target of the symbolic link at p.
func (c *Client) ReadLink(ctx context.Context, p string) (string, error) {
	return c.onePath(ctx, "readlink", wire.TypeReadLink, p)
}

func (c *Client) stat(ctx context.Context, op string, kind wire.Type, p string) (wire.Attrs, error) {
	r, err := expect[*wire.AttrsReply](ctx, c, op, &wire.PathRequest{Kind: kind, Path: p})
	if err != nil {
		return wire.Attrs{}, err
	}
	return r.Attrs, nil
}

// Stat returns the attributes of p, following symbolic links.
func (c *Client) Stat(ctx context.Context, p string) (wire.Attrs, error) {
	return c.stat(ctx, "stat", wire.TypeStat, p)
}

// LStat returns the attributes of p without following a final symbolic link.
func (c *Client) LStat(ctx context.Context, p string) (wire.Attrs, error) {
	return c.stat(ctx, "lstat", wire.TypeLStat, p)
}

// FStat returns the attributes of an open file.
func (c *Client) FStat(ctx context.Context, h Handle) (wire.Attrs, error) {
	r, err := expect[*wire.AttrsReply](ctx, c, "fstat", &wire.HandleRequest{Kind: wire.TypeFStat, Handle: string(h)})
	if err != nil {
		return wire.Attrs{}, err
	}
	return r.Attrs, nil
}

// Open opens the file at p for reading.
func (c *Client) Open(ctx context.Context, p string) (Handle, error) {
	r, err := expect[*wire.HandleReply](ctx, c, "open", &wire.Open{Path: p, Flags: wire.FlagRead})
	if err != nil {
		return "", err
	}
	return Handle(r.Handle), nil
}

// CloseHandle releases a handle from [Client.Open].
func (c *Client) CloseHandle(ctx context.Context, h Handle) error {
	return c.expectOK(ctx, "close", &wire.Close{Handle: string(h)})
}

// closeDetached sends a CLOSE for h and returns once it is written, without
// waiting for the server's answer: a listing then costs one round trip less.
// It works after the operation's ctx has ended. Waiting for a free in-flight
// slot and for the write is bounded by closeTimeout.
func (c *Client) closeDetached(ctx context.Context, h Handle) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	if err := c.sendDetached(ctx, &wire.Close{Handle: string(h)}); err != nil {
		c.log.Debug(ctx, "sftp close failed", slog.Any(logx.KeyErr, err))
	}
}

// Read asks for up to n bytes at offset off. The server may return fewer
// bytes than asked, even when more are available. At the end of the file it
// returns [io.EOF] and no data. n larger than [Client.MaxRead] is reduced to
// it. A reply with more data than asked for is [ErrProtocol].
func (c *Client) Read(ctx context.Context, h Handle, off uint64, n int) ([]byte, error) {
	n = min(n, c.MaxRead())
	if n <= 0 {
		return nil, nil
	}
	msg, err := c.roundTrip(ctx, &wire.Read{Handle: string(h), Offset: off, Len: uint32(n)}) //nolint:gosec // n <= MaxRead <= 1<<30
	if err != nil {
		return nil, err
	}
	switch m := msg.(type) {
	case *wire.Data:
		if len(m.Data) > n {
			return nil, fmt.Errorf("%w: read returned %d bytes, asked for %d", ErrProtocol, len(m.Data), n)
		}
		return m.Data, nil
	case *wire.StatusReply:
		if m.Code == wire.StatusEOF {
			return nil, io.EOF
		}
		if err := statusErr("read", m); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: read: unexpected %v reply", ErrProtocol, msg.Type())
}

// dirEntryOverhead is the bytes counted per listed entry besides its name.
const dirEntryOverhead = 128

// ReadDir lists the directory at p. It drops "." and ".." and rejects empty
// names and names containing '/' or NUL with [ErrBadName]. A server that
// keeps sending pages without entries gives [ErrNoProgress]; more than
// [Config.MaxDirEntries] entries, or more than [Config.MaxDirBytes] bytes
// of names, gives [ErrTooManyEntries]. Attrs can be empty in an entry (some
// servers omit them); the caller decides whether to [Client.LStat] it.
func (c *Client) ReadDir(ctx context.Context, p string) ([]DirEntry, error) {
	r, err := expect[*wire.HandleReply](ctx, c, "opendir", &wire.PathRequest{Kind: wire.TypeOpenDir, Path: p})
	if err != nil {
		return nil, err
	}
	h := Handle(r.Handle)
	defer c.closeDetached(ctx, h)

	var out []DirEntry
	empty := 0
	used := 0
	for {
		msg, err := c.roundTrip(ctx, &wire.HandleRequest{Kind: wire.TypeReadDir, Handle: string(h)})
		if err != nil {
			return nil, err
		}
		switch m := msg.(type) {
		case *wire.StatusReply:
			if m.Code == wire.StatusEOF {
				return out, nil
			}
			if err := statusErr("readdir", m); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%w: readdir: OK status", ErrProtocol)
		case *wire.NameReply:
			before := len(out)
			for _, e := range m.Entries {
				if e.Filename == "." || e.Filename == ".." {
					continue
				}
				if e.Filename == "" || strings.ContainsAny(e.Filename, "/\x00") {
					return nil, fmt.Errorf("%w: %q", ErrBadName, e.Filename)
				}
				if len(out) >= c.cfg.MaxDirEntries {
					return nil, fmt.Errorf("%w: more than %d", ErrTooManyEntries, c.cfg.MaxDirEntries)
				}
				if used += len(e.Filename) + dirEntryOverhead; used > c.cfg.MaxDirBytes {
					return nil, fmt.Errorf("%w: more than %d bytes", ErrTooManyEntries, c.cfg.MaxDirBytes)
				}
				attrs := e.Attrs
				attrs.Extended = nil
				out = append(out, DirEntry{Name: e.Filename, Attrs: attrs})
			}
			// A page that adds nothing, such as one with only "." and
			// "..", is no progress either.
			if len(out) == before {
				if empty++; empty >= maxEmpty {
					return nil, fmt.Errorf("%w: %d readdir replies without entries in a row", ErrNoProgress, empty)
				}
			} else {
				empty = 0
			}
		default:
			return nil, fmt.Errorf("%w: readdir: unexpected %v reply", ErrProtocol, msg.Type())
		}
	}
}
