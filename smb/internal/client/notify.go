package client

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// notifyFilter is the CompletionFilter of every watch: file and directory
// names, sizes, last write times and creation times (MS-SMB2 section
// 2.2.35).
const notifyFilter = wire.NotifyChangeFileName | wire.NotifyChangeDirName | wire.NotifyChangeSize |
	wire.NotifyChangeLastWrite | wire.NotifyChangeCreation

// Watch is a CHANGE_NOTIFY request that is waiting for changes below an
// open directory. Call [Watch.Wait] or [Watch.Cancel] once.
type Watch struct {
	c *Client
	p *session.Pending
}

// Watch asks the server to report changes in the whole subtree of the open
// directory h (MS-SMB2 section 3.2.4.17) and returns once the request is
// sent. The server answers when something changes, so the request is not
// bounded by the call timeout once the server has acknowledged it.
func (c *Client) Watch(ctx context.Context, h *Handle) (*Watch, error) {
	r := &wire.ChangeNotifyRequest{
		Flags:              wire.NotifyWatchTree,
		OutputBufferLength: c.notifyBuf,
		FileID:             h.ID,
		CompletionFilter:   notifyFilter,
	}
	req := c.tree.Request(wire.CmdChangeNotify, func(b []byte, base int) ([]byte, error) {
		return wire.AppendChangeNotifyRequest(b, base, r)
	})
	req.Size = c.notifyBuf
	req.LongPoll = true
	p, err := c.tree.Start(ctx, req)
	if err != nil {
		return nil, err
	}
	return &Watch{c: c, p: p}, nil
}

// Wait waits for the server's answer. It returns the changes it reports,
// with paths relative to the watched directory, or rescan when the server
// lost track of changes and the directory has to be listed again. When ctx
// ends, the request is cancelled and Wait returns ctx.Err().
func (w *Watch) Wait(ctx context.Context) (changes []fs.Change, rescan bool, err error) {
	r, err := w.p.Wait(ctx)
	if err != nil {
		return nil, false, err
	}
	switch st := r.Header.Status; st {
	case wire.StatusSuccess:
	case wire.StatusNotifyEnumDir:
		// The changes did not fit the buffer (MS-SMB2 section 3.3.5.19).
		return nil, true, nil
	default:
		return nil, false, &session.StatusError{Command: wire.CmdChangeNotify, Status: st}
	}
	buf, err := wire.DecodeChangeNotifyResponse(r.Msg)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	if len(buf) == 0 {
		return nil, true, nil
	}
	var entries []wire.NotifyEntry
	err = wire.ParseNotifyInformation(buf, func(e wire.NotifyEntry) {
		entries = append(entries, e)
	}, func(err error) {
		w.c.log.Debug(context.Background(), "smb notify entry skipped", slog.Any(logx.KeyErr, err))
	})
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", session.ErrProtocol, err)
	}
	return w.c.changes(entries), false, nil
}

// Cancel cancels the request if it is still waiting.
func (w *Watch) Cancel() { w.p.Cancel() }

// changes converts the entries of one response. A RENAMED_OLD_NAME entry
// followed by a RENAMED_NEW_NAME entry is one rename. An old name without a
// new one left the watched tree and counts as removed, a new name without
// an old one came from outside and counts as created. Entries whose names
// are not valid paths, and actions other than the five of MS-FSCC section
// 2.7.1, are skipped.
func (c *Client) changes(entries []wire.NotifyEntry) []fs.Change {
	var (
		out    []fs.Change
		old    string
		hasOld bool
	)
	flush := func() {
		if hasOld {
			out = append(out, fs.Change{Kind: fs.ChangeRemoved, Path: old})
			hasOld = false
		}
	}
	for _, e := range entries {
		p, ok := notifyPath(e.Name)
		if !ok {
			c.log.Debug(context.Background(), "smb notify entry skipped", slog.String("name", e.Name))
		}
		switch e.Action {
		case wire.NotifyActionRenamedOld:
			flush()
			old, hasOld = p, ok
		case wire.NotifyActionRenamedNew:
			switch {
			case hasOld && ok:
				out = append(out, fs.Change{Kind: fs.ChangeRenamed, Path: p, OldPath: old})
				hasOld = false
			case ok:
				out = append(out, fs.Change{Kind: fs.ChangeCreated, Path: p})
			default:
				flush()
			}
		case wire.NotifyActionAdded, wire.NotifyActionRemoved, wire.NotifyActionModified:
			flush()
			if !ok {
				continue
			}
			kind := fs.ChangeCreated
			switch e.Action {
			case wire.NotifyActionRemoved:
				kind = fs.ChangeRemoved
			case wire.NotifyActionModified:
				kind = fs.ChangeModified
			}
			out = append(out, fs.Change{Kind: kind, Path: p})
		}
	}
	flush()
	return out
}

// notifyPath converts a name from a notification, relative to the watched
// directory with backslash separators, to a slash-separated path that
// [ValidPath] accepts. A name with a colon (an alternate data stream), a
// NUL, an absolute form or a ".." element is refused, and so is "." and
// the empty name.
func notifyPath(name string) (string, bool) {
	p := strings.ReplaceAll(name, `\`, "/")
	if p == "." || !ValidPath(p) {
		return "", false
	}
	return p, true
}
