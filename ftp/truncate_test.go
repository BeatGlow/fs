package ftp

import (
	"errors"
	"io"
	"testing"
	"testing/fstest"

	pfs "github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

const truncSize = 100 << 10

func truncTree() fstest.MapFS {
	return fstest.MapFS{"f": {Data: content(11, truncSize), Mode: 0o644, ModTime: modTime}}
}

// readAllFrom reads name to the end with Read.
func readAllFrom(f *FS, name string) ([]byte, error) {
	file, err := f.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(file)
}

// TestTruncatedTransferWith226: the data connection ends early and the
// server still says 226. With a size stated by MLSD, that is an error.
func TestTruncatedTransferWith226(t *testing.T) {
	t.Parallel()
	srv := start(t, truncTree(), &ftptest.Options{ShortAfter: 60 << 10})
	tests := []struct {
		name string
		opts []pfs.OpenOption
		read func(f *FS) error
	}{
		{name: "ReadFile", read: func(f *FS) error { _, err := f.ReadFile("f"); return err }},
		{name: "small file", read: func(f *FS) error { _, err := readAllFrom(f, "f"); return err }},
		{name: "stream Read", opts: []pfs.OpenOption{WithReads(0, -1)}, read: func(f *FS) error {
			_, err := readAllFrom(f, "f")
			return err
		}},
		{name: "stream ReadAt", opts: []pfs.OpenOption{WithReads(0, -1)}, read: func(f *FS) error {
			file, err := f.Open("f")
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			_, err = file.(io.ReaderAt).ReadAt(make([]byte, truncSize), 0)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := dialTo(t, srv, "/", tc.opts...)
			if err := tc.read(f); !errors.Is(err, ErrTruncated) {
				t.Errorf("error = %v, want ErrTruncated", err)
			}
		})
	}
}

// TestTruncationNeedsAStatedSize: without a size from the server nothing
// says that the file is longer, so the short transfer is accepted.
func TestTruncationNeedsAStatedSize(t *testing.T) {
	t.Parallel()
	srv := start(t, truncTree(), &ftptest.Options{
		ShortAfter: 60 << 10, NoMLSD: true, NoSIZE: true, ListFormat: ftptest.ListGarbage,
	})
	f := dialTo(t, srv, "/")
	got, err := f.ReadFile("f")
	if err != nil || len(got) != 60<<10 {
		t.Errorf("ReadFile = %d bytes, %v; want the 60 KiB the server sent", len(got), err)
	}
}

// staleSize answers SIZE with the old length of the file, as a server whose
// SIZE disagrees with what it sends.
func staleSize(cmd, _ string) *ftptest.Fault {
	if cmd == "SIZE" {
		return &ftptest.Fault{Reply: "213 102400"}
	}
	return nil
}

// TestLongerThanStated: the file grew after Open, and the transfer sends
// more than the size MLST gave. The MLST size may be approximate, so SIZE
// decides, and here it names the length from before.
func TestLongerThanStated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts []pfs.OpenOption
	}{
		{name: "small file"},
		{name: "stream", opts: []pfs.OpenOption{WithReads(0, -1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := ftptest.NewMutFS(truncTree())
			srv := start(t, m, &ftptest.Options{Fault: staleSize})
			f := dialTo(t, srv, "/", tc.opts...)
			file, err := f.Open("f")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			m.Set("f", &fstest.MapFile{Data: content(12, 2*truncSize), Mode: 0o644, ModTime: modTime})
			got, err := io.ReadAll(file)
			if !errors.Is(err, pfs.ErrChanged) {
				t.Errorf("ReadAll = %d bytes, %v; want ErrChanged", len(got), err)
			}
		})
	}
}

// TestReadFileLongerThanStated: the file grows between the stat that
// ReadFile starts with and the transfer.
func TestReadFileLongerThanStated(t *testing.T) {
	t.Parallel()
	m := ftptest.NewMutFS(truncTree())
	srv := start(t, m, &ftptest.Options{
		Fault: func(cmd, arg string) *ftptest.Fault {
			if cmd == "RETR" {
				m.Set("f", &fstest.MapFile{Data: content(12, 2*truncSize), Mode: 0o644, ModTime: modTime})
			}
			return staleSize(cmd, arg)
		},
	})
	f := dialTo(t, srv, "/")
	if _, err := f.ReadFile("f"); !errors.Is(err, pfs.ErrChanged) {
		t.Errorf("ReadFile error = %v, want ErrChanged", err)
	}
}
