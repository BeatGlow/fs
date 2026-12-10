package sftp

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestFSTestFS(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, fsTestTree(), nil), "/")
	if err := fstest.TestFS(f, "hello.txt", "music/a.flac", "music/sub/c.mp3", "medium.bin", "many/f039"); err != nil {
		t.Fatal(err)
	}
}

func TestFSTestFSSub(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, fsTestTree(), nil), "/")
	sub, err := fs.Sub(f, "music")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.flac", "sub/c.mp3"); err != nil {
		t.Fatal(err)
	}
}

func TestFSTestFSRootPath(t *testing.T) {
	t.Parallel()
	srv := start(t, fsTestTree(), nil)
	f := dialTo(t, srv, "/music")
	if err := fstest.TestFS(f, "a.flac", "sub/c.mp3"); err != nil {
		t.Fatal(err)
	}
}

func TestFSTestFSNoAttrsServer(t *testing.T) {
	t.Parallel()
	srv := start(t, fsTestTree(), nil)
	srv.Faults().Reset()
	f := dialTo(t, srv, "/music")
	if err := fstest.TestFS(f, "a.flac"); err != nil {
		t.Fatal(err)
	}
}
