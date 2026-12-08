package fs

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

// plain is an io/fs.FS without Type.
func plainFS() FS {
	return Wrap("custom", fstest.MapFS{
		"a.txt":     {Data: []byte("alpha")},
		"sub/b.txt": {Data: []byte("bravo")},
	})
}

func TestWrappersPreserveType(t *testing.T) {
	t.Parallel()
	dir := populate(t)
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	tests := []struct {
		name string
		fsys FS
		want string
		dir  string
	}{
		{"custom", plainFS(), "custom", "sub"},
		{"memory", testMem(), "memory", "sub"},
		{"root", root, "file", "sub"},
		{"dirfs", DirFS(dir), "file", "sub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, err := Sub(tt.fsys, tt.dir)
			if err != nil {
				t.Fatal(err)
			}
			if s.Type() != tt.want {
				t.Errorf("Type = %q want %q", s.Type(), tt.want)
			}
			b, err := ReadFile(s, "b.txt")
			if err != nil || string(b) != "bravo" {
				t.Errorf("ReadFile = %q, %v", b, err)
			}
			if _, err := Sub(tt.fsys, "/bad"); err == nil {
				t.Error("Sub invalid path succeeded")
			}
		})
	}
}

func TestWrapperFuncs(t *testing.T) {
	t.Parallel()
	f := plainFS()
	es, err := ReadDir(f, ".")
	if err != nil || len(es) != 2 {
		t.Fatalf("ReadDir = %v, %v", es, err)
	}
	fi, err := Stat(f, "a.txt")
	if err != nil || fi.Size() != 5 {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	g, err := Glob(f, "*.txt")
	if err != nil || len(g) != 1 || g[0] != "a.txt" {
		t.Fatalf("Glob = %v, %v", g, err)
	}
	var seen []string
	err = WalkDir(f, ".", func(p string, _ DirEntry, err error) error {
		seen = append(seen, p)
		return err
	})
	if err != nil || strings.Join(seen, ",") != ".,a.txt,sub,sub/b.txt" {
		t.Fatalf("WalkDir = %v, %v", seen, err)
	}
	if !ValidPath("a/b") || ValidPath("/a") {
		t.Error("ValidPath")
	}
	de := FileInfoToDirEntry(fi)
	if de.Name() != "a.txt" || !strings.Contains(FormatFileInfo(fi), "a.txt") || !strings.Contains(FormatDirEntry(de), "a.txt") {
		t.Error("format helpers")
	}
}

func TestStatTypedReportsKind(t *testing.T) {
	t.Parallel()
	dir := populate(t)
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	tests := []struct {
		name string
		fsys FS
		path string
		want string
	}{
		{"memory", testMem(), "a.txt", "memory"},
		{"memory dir", testMem(), "sub", "memory"},
		{"root", root, "a.txt", "file"},
		{"dirfs", DirFS(dir), "sub/b.txt", "file"},
		{"wrapped", plainFS(), "a.txt", "custom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi, err := StatTyped(tt.fsys, tt.path)
			if err != nil {
				t.Fatal(err)
			}
			if fi.FSType() != tt.want {
				t.Errorf("FSType = %q want %q", fi.FSType(), tt.want)
			}
			if _, err := StatTyped(tt.fsys, "missing"); !errors.Is(err, ErrNotExist) {
				t.Errorf("missing: %v", err)
			}
		})
	}
}
