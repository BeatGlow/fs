package ftp

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// manyFiles serves n small files.
func manyFiles(n int) fstest.MapFS {
	m := fstest.MapFS{}
	for i := range n {
		m[fmt.Sprintf("f%04d", i)] = &fstest.MapFile{Data: []byte("x"), Mode: 0o644, ModTime: modTime}
	}
	return m
}

// TestResolveUnknownDoesNotRelist: 200 MLSD lines without a type, and a
// server without SIZE. Every probe used to end in a new listing of the
// directory.
func TestResolveUnknownDoesNotRelist(t *testing.T) {
	t.Parallel()
	extra := make([]string, 200)
	for i := range extra {
		extra[i] = fmt.Sprintf("modify=20240310123456; u%03d", i)
	}
	srv := start(t, fstest.MapFS{}, &ftptest.Options{NoSIZE: true, ExtraList: extra})
	f := dialTo(t, srv, "/")
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 200 {
		t.Fatalf("ReadDir returned %d entries, want 200", len(ents))
	}
	for _, e := range ents {
		if e.IsDir() || !e.Type().IsRegular() {
			t.Fatalf("%s: type %v, want a regular file", e.Name(), e.Type())
		}
	}
	if n := srv.Count("MLSD") + srv.Count("LIST") + srv.Count("NLST"); n > 2 {
		t.Errorf("%d listings for one ReadDir, want at most 2", n)
	}
}

// TestResolveUnknownCap: a 2000-name NLST listing is probed for at most
// maxProbes names; the rest are plain files.
func TestResolveUnknownCap(t *testing.T) {
	t.Parallel()
	const n = 2000
	srv := start(t, manyFiles(n), &ftptest.Options{NoMLSD: true, ListFormat: ftptest.ListGarbage})
	f := dialTo(t, srv, "/")
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != n {
		t.Fatalf("ReadDir returned %d entries, want %d", len(ents), n)
	}
	if got := srv.Count("CWD"); got > maxProbes+2 {
		t.Errorf("%d CWD probes, want at most maxProbes+2 = %d", got, maxProbes+2)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			t.Fatalf("%s: type %v, want a regular file", e.Name(), e.Type())
		}
	}
}

// TestStatLinksDoNotList: MLST reports links, and Stat asks for the target
// without listing the parent.
func TestStatLinksDoNotList(t *testing.T) {
	t.Parallel()
	links := map[string]string{}
	for i := range 50 {
		links[fmt.Sprintf("/lnk%02d", i)] = "/hello.txt"
	}
	srv := start(t, testTree(), &ftptest.Options{
		Links: links,
		Fault: func(cmd, arg string) *ftptest.Fault {
			if cmd == "MLST" && strings.HasPrefix(arg, "/lnk") {
				return &ftptest.Fault{Reply: "250-Listing " + arg + "\n type=OS.unix=slink:/hello.txt;modify=20240310123456; " + arg + "\n250 End"}
			}
			return nil
		},
	})
	f := dialTo(t, srv, "/")
	for i := range 50 {
		name := fmt.Sprintf("lnk%02d", i)
		fi, err := f.Stat(name)
		if err != nil || fi.IsDir() || fi.Size() != 13 || fi.Name() != name {
			t.Fatalf("Stat(%s) = %v, %v; want the 13-byte file named %s", name, fi, err, name)
		}
	}
	if n := srv.Count("MLSD") + srv.Count("LIST"); n != 0 {
		t.Errorf("%d listings for 50 Stat calls on links, want 0", n)
	}
}
