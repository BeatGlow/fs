package fs

import (
	"context"
	"io"
	"io/fs"
	"time"
)

// WithTimeout returns a view of f in which every operation called with a nil
// context, including the plain [io/fs] and io methods, gets a deadline of d.
// Operations called with a non-nil context use that context unchanged.
//
// The deadline applies to each call (Open, Stat, ReadDir, Read, ReadAt, Seek),
// not to the lifetime of an open file, so long playback works while a stalled
// read still fails. Files opened through the view keep the timeout for their
// plain methods. The view keeps Type, StatTyped, [IdentityInfo] and Sub; the
// result of Sub keeps the timeout. If d is not positive, WithTimeout returns f
// unchanged.
//
// The deadline is a context deadline: it stops a call before it starts or at
// a point where the underlying file system checks the context. It cannot
// interrupt a system call that is already blocked, such as an open of a
// named pipe on a file system that does not guard against it.
func WithTimeout(f FS, d time.Duration) FS {
	if d <= 0 {
		return f
	}
	return &timeoutFS{f: f, d: d}
}

// withDeadline returns ctx, or a context that expires after d when ctx is nil.
func withDeadline(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if ctx != nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.Background(), d)
}

type timeoutFS struct {
	f FS
	d time.Duration
}

var (
	_ FS          = (*timeoutFS)(nil)
	_ ReadFileFS  = (*timeoutFS)(nil)
	_ ReadDirFS   = (*timeoutFS)(nil)
	_ StatFS      = (*timeoutFS)(nil)
	_ SubFS       = (*timeoutFS)(nil)
	_ TypedStatFS = (*timeoutFS)(nil)
)

func (t *timeoutFS) Type() string { return t.f.Type() }

func (t *timeoutFS) Open(name string) (fs.File, error) { return openPlain(t, name) }

func (t *timeoutFS) OpenContext(ctx context.Context, name string) (File, error) {
	ctx, cancel := withDeadline(ctx, t.d)
	defer cancel()
	f, err := t.f.OpenContext(ctx, name)
	if err != nil {
		return nil, err
	}
	tf := timeoutFile{File: f, d: t.d}
	if isDirFile(f) {
		return &timeoutDir{timeoutFile: tf}, nil
	}
	return &tf, nil
}

func (t *timeoutFS) Stat(name string) (FileInfo, error) { return t.StatContext(noCtx, name) }

func (t *timeoutFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	ctx, cancel := withDeadline(ctx, t.d)
	defer cancel()
	return t.f.StatContext(ctx, name)
}

func (t *timeoutFS) StatTyped(name string) (TypedFileInfo, error) {
	return t.StatTypedContext(noCtx, name)
}

// StatTypedContext is like StatTyped but applies the timeout when ctx is nil.
func (t *timeoutFS) StatTypedContext(ctx context.Context, name string) (TypedFileInfo, error) {
	ctx, cancel := withDeadline(ctx, t.d)
	defer cancel()
	return statTypedCtx(ctx, t.f, name)
}

func (t *timeoutFS) ReadDir(name string) ([]DirEntry, error) { return t.ReadDirContext(noCtx, name) }

func (t *timeoutFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	ctx, cancel := withDeadline(ctx, t.d)
	defer cancel()
	return t.f.ReadDirContext(ctx, name)
}

func (t *timeoutFS) ReadFile(name string) ([]byte, error) { return t.ReadFileContext(noCtx, name) }

func (t *timeoutFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	ctx, cancel := withDeadline(ctx, t.d)
	defer cancel()
	return t.f.ReadFileContext(ctx, name)
}

// Sub returns a view of the subtree rooted at dir that keeps the timeout.
func (t *timeoutFS) Sub(dir string) (fs.FS, error) {
	sub, err := Sub(t.f, dir)
	if err != nil {
		return nil, err
	}
	return &timeoutFS{f: sub, d: t.d}, nil
}

// timeoutFile applies the timeout to the Context methods of a regular file
// that are called with a nil context.
type timeoutFile struct {
	File
	d time.Duration
}

var (
	_ File        = (*timeoutFile)(nil)
	_ io.ReaderAt = (*timeoutFile)(nil)
	_ io.Seeker   = (*timeoutFile)(nil)
	_ ReadDirFile = (*timeoutDir)(nil)
)

// PreferredReadSize forwards the read size hint of the underlying file, or
// reports 0 (no preference) when it has none.
func (f *timeoutFile) PreferredReadSize() int {
	if p, ok := f.File.(interface{ PreferredReadSize() int }); ok {
		return p.PreferredReadSize()
	}
	return 0
}

func (f *timeoutFile) Read(p []byte) (int, error) { return f.ReadContext(noCtx, p) }

func (f *timeoutFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	ctx, cancel := withDeadline(ctx, f.d)
	defer cancel()
	return f.File.ReadContext(ctx, p)
}

func (f *timeoutFile) ReadAt(p []byte, off int64) (int, error) {
	return f.ReadAtContext(noCtx, p, off)
}

func (f *timeoutFile) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	ctx, cancel := withDeadline(ctx, f.d)
	defer cancel()
	return f.File.ReadAtContext(ctx, p, off)
}

func (f *timeoutFile) Seek(offset int64, whence int) (int64, error) {
	return f.SeekContext(noCtx, offset, whence)
}

func (f *timeoutFile) SeekContext(ctx context.Context, offset int64, whence int) (int64, error) {
	ctx, cancel := withDeadline(ctx, f.d)
	defer cancel()
	return f.File.SeekContext(ctx, offset, whence)
}

func (f *timeoutFile) ReadDirContext(ctx context.Context, n int) ([]DirEntry, error) {
	ctx, cancel := withDeadline(ctx, f.d)
	defer cancel()
	return f.File.ReadDirContext(ctx, n)
}

// timeoutDir is a timeoutFile for a directory; it adds the plain ReadDir.
type timeoutDir struct{ timeoutFile }

func (d *timeoutDir) ReadDir(n int) ([]DirEntry, error) { return d.ReadDirContext(noCtx, n) }

// Ping pings the wrapped file system, with the deadline when ctx is nil. It
// returns an error matching [errors.ErrUnsupported] when that is not a
// [Pinger].
func (t *timeoutFS) Ping(ctx context.Context) error {
	ctx, cancel := withDeadline(ctx, t.d)
	defer cancel()
	return Ping(ctx, t.f)
}
