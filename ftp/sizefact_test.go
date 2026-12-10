package ftp

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/fstest"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestApproximateSizeFact: the size fact of MLSD and MLST may be off
// (RFC 3659 §7.5.7), so a transfer of another length is accepted when SIZE
// confirms it, or when the server has no SIZE.
func TestApproximateSizeFact(t *testing.T) {
	t.Parallel()
	const n = 1000
	data := content(21, n)
	tree := fstest.MapFS{"f": {Data: data, Mode: 0o644, ModTime: modTime}}
	reads := []struct {
		name string
		opts []pfs.OpenOption
		read func(f *FS) ([]byte, error)
	}{
		{name: "ReadFile", read: func(f *FS) ([]byte, error) { return f.ReadFile("f") }},
		{name: "small file", read: func(f *FS) ([]byte, error) { return readAllFrom(f, "f") }},
		{name: "stream Read", opts: []pfs.OpenOption{WithReads(0, -1)}, read: func(f *FS) ([]byte, error) {
			return readAllFrom(f, "f")
		}},
		{name: "stream small buffer", opts: []pfs.OpenOption{WithReads(0, -1)}, read: func(f *FS) ([]byte, error) {
			file, err := f.Open("f")
			if err != nil {
				return nil, err
			}
			defer func() { _ = file.Close() }()
			var out []byte
			buf := make([]byte, 100) // reads cross the stated size without ending on it
			for {
				m, err := file.Read(buf)
				out = append(out, buf[:m]...)
				if errors.Is(err, io.EOF) {
					return out, nil
				}
				if err != nil {
					return out, err
				}
			}
		}},
		{name: "stream ReadAt", opts: []pfs.OpenOption{WithReads(0, -1)}, read: func(f *FS) ([]byte, error) {
			file, err := f.Open("f")
			if err != nil {
				return nil, err
			}
			defer func() { _ = file.Close() }()
			p := make([]byte, n)
			m, err := file.(io.ReaderAt).ReadAt(p, 0)
			return p[:m], err
		}},
	}
	servers := []struct {
		name string
		opts ftptest.Options
	}{
		{name: "fact too small, SIZE exact", opts: ftptest.Options{SizeFactDelta: -10}},
		{name: "fact too large, SIZE exact", opts: ftptest.Options{SizeFactDelta: 10}},
		{name: "fact too small, no SIZE", opts: ftptest.Options{SizeFactDelta: -10, NoSIZE: true}},
		{name: "fact too large, no SIZE", opts: ftptest.Options{SizeFactDelta: 10, NoSIZE: true}},
	}
	for _, sv := range servers {
		for _, rd := range reads {
			t.Run(sv.name+"/"+rd.name, func(t *testing.T) {
				t.Parallel()
				srv := start(t, tree, &sv.opts)
				f := dialTo(t, srv, "/", rd.opts...)
				got, err := rd.read(f)
				if err != nil || !bytes.Equal(got, data) {
					t.Errorf("read = %d bytes, %v; want all %d bytes and no error", len(got), err, n)
				}
			})
		}
	}
}

// TestCutTransferWithApproximateFact: the transfer ends early and SIZE says
// the file is longer, so the size fact being approximate does not excuse it.
func TestCutTransferWithApproximateFact(t *testing.T) {
	t.Parallel()
	srv := start(t, truncTree(), &ftptest.Options{ShortAfter: 60 << 10, SizeFactDelta: -10})
	f := dialTo(t, srv, "/")
	if _, err := f.ReadFile("f"); !errors.Is(err, ErrTruncated) {
		t.Errorf("ReadFile error = %v, want ErrTruncated", err)
	}
}
