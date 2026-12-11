package fs

import (
	"context"
	"errors"
	"io"
	"sync"
)

// noCtx is the nil context that the plain methods pass to the Context methods.
// A nil context is valid everywhere in this module and means no cancellation.
var noCtx context.Context

// orBackground returns ctx, or [context.Background] when ctx is nil.
func orBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// checkCtx returns a [*PathError] wrapping ctx.Err() if ctx is done. A nil ctx
// is never done.
func checkCtx(ctx context.Context, op, name string) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return &PathError{Op: op, Path: name, Err: err}
	}
	return nil
}

// dirNoSeek provides the random-access methods of a directory, which all fail
// with [ErrInvalid]. Embed it in directory [File] implementations.
type dirNoSeek struct{ dirPath string }

func (d dirNoSeek) ReadAt(p []byte, off int64) (int, error) { return d.ReadAtContext(noCtx, p, off) }

func (d dirNoSeek) ReadAtContext(ctx context.Context, _ []byte, _ int64) (int, error) {
	if err := checkCtx(ctx, "read", d.dirPath); err != nil {
		return 0, err
	}
	return 0, invalid("read", d.dirPath)
}

func (d dirNoSeek) Seek(offset int64, whence int) (int64, error) {
	return d.SeekContext(noCtx, offset, whence)
}

func (d dirNoSeek) SeekContext(ctx context.Context, _ int64, _ int) (int64, error) {
	if err := checkCtx(ctx, "seek", d.dirPath); err != nil {
		return 0, err
	}
	return 0, invalid("seek", d.dirPath)
}

// notDir provides ReadDirContext for a regular file, which fails with
// ErrInvalid. Embed it in regular [File] implementations.
type notDir struct{ filePath string }

func (f notDir) ReadDirContext(ctx context.Context, _ int) ([]DirEntry, error) {
	if err := checkCtx(ctx, "readdir", f.filePath); err != nil {
		return nil, err
	}
	return nil, invalid("readdir", f.filePath)
}

// defaultChunk is the read size of [Reader.WriteTo].
const (
	defaultChunk = 32 << 10
	minChunk     = 4 << 10
	maxChunk     = 16 << 20
)

// chunkPool holds default-size WriteTo buffers. A buffer is only ever read
// back up to the n bytes that the last Read stored in it, so reusing one
// without clearing leaks nothing.
var chunkPool = sync.Pool{New: func() any {
	b := make([]byte, defaultChunk)
	return &b
}}

// Reader binds a context to a [File] so that it can be used where an
// [io.Reader], [io.ReaderAt], [io.Seeker] or [io.WriterTo] is expected. Every
// call goes to the matching Context method of the file with the context given
// to [NewReader].
//
// Reader is the one place in this module that stores a context. Like the
// file's own offset, a Reader is not safe for concurrent use, except that
// ReadAt may be called concurrently when the file allows it.
type Reader struct {
	ctx  context.Context
	f    File
	size int
}

var (
	_ io.Reader   = (*Reader)(nil)
	_ io.ReaderAt = (*Reader)(nil)
	_ io.Seeker   = (*Reader)(nil)
	_ io.WriterTo = (*Reader)(nil)
)

// NewReader returns a [Reader] that reads f using ctx. A nil ctx means no
// cancellation. WriteTo reads in chunks of 32 KiB, or of f's
// PreferredReadSize if f has such a method that returns a positive size,
// clamped to between 4 KiB and 16 MiB.
func NewReader(ctx context.Context, f File) *Reader {
	size := defaultChunk
	if p, ok := f.(interface{ PreferredReadSize() int }); ok {
		if n := p.PreferredReadSize(); n > 0 {
			size = min(max(n, minChunk), maxChunk)
		}
	}
	return &Reader{ctx: orBackground(ctx), f: f, size: size}
}

// Read implements [io.Reader].
func (r *Reader) Read(p []byte) (int, error) { return r.f.ReadContext(r.ctx, p) }

// ReadAt implements [io.ReaderAt].
func (r *Reader) ReadAt(p []byte, off int64) (int, error) { return r.f.ReadAtContext(r.ctx, p, off) }

// Seek implements [io.Seeker].
func (r *Reader) Seek(offset int64, whence int) (int64, error) {
	return r.f.SeekContext(r.ctx, offset, whence)
}

// WriteTo implements [io.WriterTo]. It copies the rest of the file to w and
// returns the number of bytes written. A clean end of file is not an error.
func (r *Reader) WriteTo(w io.Writer) (int64, error) {
	var buf []byte
	if r.size == defaultChunk {
		bp := chunkPool.Get().(*[]byte)
		defer chunkPool.Put(bp)
		buf = *bp
	} else {
		buf = make([]byte, r.size)
	}
	var total int64
	for {
		n, rerr := r.f.ReadContext(r.ctx, buf)
		if n > 0 {
			wn, werr := w.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn < n {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(rerr, io.EOF) {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}
