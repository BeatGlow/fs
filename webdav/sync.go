package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"personal/fs/webdav/internal/dav"
)

// ErrSyncUnsupported is returned by [FS.Changes] when the server does not
// advertise the sync-collection report for the collection, or when
// Options.DisableSync is set. It matches [errors.ErrUnsupported]; callers
// then list the collection with ReadDir instead.
var ErrSyncUnsupported = fmt.Errorf("webdav: server does not support sync-collection: %w", errors.ErrUnsupported)

// ChangeSet is the result of [FS.Changes].
type ChangeSet struct {
	// Token is the sync token to pass to the next call. It is opaque; the
	// caller stores it. It changes only when the collection did.
	Token string

	// Changed lists the members that were added or modified since the
	// token, with their attributes, sorted by name. After a full sync it
	// lists every member.
	Changed []fs.DirEntry

	// Removed lists the names of members deleted since the token, sorted.
	// It is empty after a full sync.
	Removed []string

	// Full reports that the result is not a delta: the token was empty or
	// the server no longer accepted it, so Changed holds the whole
	// collection and the caller should drop what it knew.
	Full bool
}

// maxSyncRounds bounds the REPORT requests of one Changes call, which repeats
// while the server truncates its answer.
const maxSyncRounds = 64

var errTokenExpired = errors.New("webdav: sync token expired")

// Changes reports what changed in the collection dir since token, using the
// sync-collection report of RFC 6578. An empty token starts a full sync. The
// names in the result are relative to dir, like the names ReadDir returns.
//
// Only the members of dir itself are reported (sync level 1); a change deeper
// in the tree needs a call for each directory, and a directory's token does
// not have to move when a descendant changes.
//
// If the server rejects the token (403 with valid-sync-token), Changes starts
// over with an empty token and returns a full result. If the server cuts a
// reply short with a 507 marker, Changes repeats the request with the new
// token until the answer is complete. It returns [ErrSyncUnsupported] when
// the collection does not advertise the report.
//
// Apache mod_dav does not implement sync-collection, so against it Changes
// always returns ErrSyncUnsupported. SabreDAV, Nextcloud and ownCloud do.
func (f *FS) Changes(ctx context.Context, dir, token string) (*ChangeSet, error) {
	if err := check("changes", dir); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "changes", dir)
	if err != nil {
		return nil, err
	}
	defer done()
	u := f.urlFor(dir, true)
	ok, err := f.c.syncSupported(ctx, u, false)
	if err != nil {
		return nil, f.c.pathError("changes", dir, err)
	}
	if !ok {
		return nil, &fs.PathError{Op: "changes", Path: dir, Err: ErrSyncUnsupported}
	}
	cs, err := f.syncRounds(ctx, u, token)
	if errors.Is(err, errTokenExpired) && token != "" {
		// Check support again before starting over, as RFC 6578 allows
		// a server to change.
		if ok, err = f.c.syncSupported(ctx, u, true); err == nil && !ok {
			return nil, &fs.PathError{Op: "changes", Path: dir, Err: ErrSyncUnsupported}
		}
		if err == nil {
			cs, err = f.syncRounds(ctx, u, "")
		}
	}
	if err != nil {
		return nil, f.c.pathError("changes", dir, err)
	}
	return cs, nil
}

// syncSupported reports whether the collection at u advertises
// sync-collection. The answer is cached per collection unless refresh is set.
func (c *core) syncSupported(ctx context.Context, u *url.URL, refresh bool) (bool, error) {
	if c.opts.DisableSync {
		return false, nil
	}
	key := u.String()
	c.syncMu.Lock()
	ok, known := c.syncSupport[key]
	c.syncMu.Unlock()
	if known && !refresh {
		return ok, nil
	}
	resp, err := c.do(ctx, "PROPFIND", u, http.Header{
		"Depth":        {"0"},
		"Content-Type": {"application/xml; charset=utf-8"},
		"Prefer":       {"return=minimal"},
	}, string(dav.SupportedReportSetBody()))
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusMultiStatus {
		return false, c.davStatusError(resp)
	}
	ok = false
	dec := dav.NewDecoder(resp.Body, c.decoderConfig())
	for {
		r, err := dec.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, err
		}
		props, _ := r.Props()
		if props.SupportsReport(dav.ReportSyncCollection) {
			ok = true
		}
	}
	c.syncMu.Lock()
	if c.syncSupport == nil {
		c.syncSupport = map[string]bool{}
	}
	c.syncSupport[key] = ok
	c.syncMu.Unlock()
	return ok, nil
}

// syncRounds sends the REPORT, repeating it while the reply is truncated, and
// merges the answers.
func (f *FS) syncRounds(ctx context.Context, u *url.URL, token string) (*ChangeSet, error) {
	cs := &ChangeSet{Full: token == ""}
	changed := map[string]dirEntry{}
	removed := map[string]struct{}{}
	for range maxSyncRounds {
		next, truncated, err := f.syncOnce(ctx, u, token, changed, removed)
		if err != nil {
			return nil, err
		}
		if !truncated {
			if next == "" {
				return nil, errors.New("webdav: sync-collection reply has no sync-token")
			}
			cs.Token = next
			for _, e := range changed {
				cs.Changed = append(cs.Changed, e)
			}
			slices.SortFunc(cs.Changed, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
			for n := range removed {
				cs.Removed = append(cs.Removed, n)
			}
			slices.Sort(cs.Removed)
			return cs, nil
		}
		if next == "" || next == token {
			return nil, errors.New("webdav: sync-collection reply is truncated and makes no progress")
		}
		token = next
	}
	return nil, fmt.Errorf("webdav: sync-collection reply still truncated after %d requests", maxSyncRounds)
}

// syncOnce sends one REPORT and merges its entries into changed and removed.
// It returns the new token and whether the reply was cut short by a 507
// marker.
func (f *FS) syncOnce(ctx context.Context, u *url.URL, token string, changed map[string]dirEntry, removed map[string]struct{}) (string, bool, error) {
	body, err := dav.SyncCollectionBody(token, f.c.extraProps()...)
	if err != nil {
		return "", false, err
	}
	resp, err := f.c.do(ctx, "REPORT", u, http.Header{"Content-Type": {"application/xml; charset=utf-8"}}, string(body))
	if err != nil {
		return "", false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusMultiStatus {
		derr := f.c.davStatusError(resp)
		var we *Error
		if errors.As(derr, &we) {
			switch we.Precondition {
			case "valid-sync-token":
				return "", false, errTokenExpired
			case "supported-report":
				f.c.forgetSync(u)
				return "", false, ErrSyncUnsupported
			}
		}
		return "", false, derr
	}
	final := u
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL
	}
	base, err := dav.NewBase(final)
	if err != nil {
		return "", false, err
	}
	dec := dav.NewDecoder(resp.Body, f.c.decoderConfig())
	truncated := false
	for {
		r, err := dec.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", false, err
		}
		if r.Truncated() {
			truncated = true
			continue
		}
		ref, err := base.Resolve(r.Href)
		if err != nil {
			f.c.log.Debug("webdav: ignoring href", "href", clipHref(r.Href), "err", err)
			continue
		}
		if ref.Name == "." || strings.Contains(ref.Name, "/") {
			continue // the collection itself, or deeper than sync level 1
		}
		if r.Removed() {
			delete(changed, ref.Name)
			removed[ref.Name] = struct{}{}
			continue
		}
		props, perr := r.Props()
		delete(removed, ref.Name)
		changed[ref.Name] = dirEntry{info: f.c.infoFor(ref.Name, props, ref.Dir), err: perr}
	}
	return dec.SyncToken(), truncated, nil
}

// forgetSync drops the cached support answer for the collection at u.
func (c *core) forgetSync(u *url.URL) {
	c.syncMu.Lock()
	delete(c.syncSupport, u.String())
	c.syncMu.Unlock()
}
