package sftp

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSymlinkConfinement(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	// The root of the view is /jail: "up", "abs", and "dotdot" point out of it.
	f := dialTo(t, srv, "/jail")
	tests := []struct {
		name string
		want string // content, or "" for an error
		err  error
	}{
		{name: "in.txt", want: "inside"},
		{name: "relin", want: "inside"},
		{name: "absin", want: "inside"}, // an absolute target inside the root
		{name: "up", err: fs.ErrInvalid},
		{name: "abs", err: fs.ErrInvalid},
		{name: "dotdot", err: fs.ErrInvalid},
		{name: "loop1", err: fs.ErrInvalid},
		{name: "../secret.txt", err: fs.ErrInvalid},
		{name: "sub/../in.txt", err: fs.ErrInvalid}, // not a valid fs path
		{name: "nope", err: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := f.ReadFile(tt.name)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("ReadFile(%q) = %q, %v; want %v", tt.name, got, err, tt.err)
				}
				if _, err := f.Stat(tt.name); !errors.Is(err, tt.err) {
					t.Fatalf("Stat(%q) = %v; want %v", tt.name, err, tt.err)
				}
				if _, err := f.Open(tt.name); !errors.Is(err, tt.err) {
					t.Fatalf("Open(%q) = %v; want %v", tt.name, err, tt.err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Fatalf("ReadFile(%q) = %q, %v; want %q", tt.name, got, err, tt.want)
			}
		})
	}
}

func TestSymlinkEscapeMessage(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/jail")
	_, err := f.ReadFile("up")
	if err == nil || !strings.Contains(err.Error(), "leaves the root") {
		t.Fatalf("err = %v", err)
	}
	_, err = f.ReadFile("loop1")
	if err == nil || !strings.Contains(err.Error(), "too many symbolic links") {
		t.Fatalf("err = %v", err)
	}
}

func TestSymlinkInDirectoryWalk(t *testing.T) {
	t.Parallel()
	m := fstest.MapFS{
		"root/real/file.txt": {Data: []byte("deep"), Mode: 0o644},
		"root/a":             {Data: []byte("real"), Mode: fs.ModeSymlink | 0o777},
		"root/b":             {Data: []byte("a/../real"), Mode: fs.ModeSymlink | 0o777}, // walks through a link and back
		"root/rootself":      {Data: []byte("/root"), Mode: fs.ModeSymlink | 0o777},
		"root/rootdot":       {Data: []byte("."), Mode: fs.ModeSymlink | 0o777},
		"root/c":             {Data: []byte("real/file.txt/x"), Mode: fs.ModeSymlink | 0o777},
		"root/empty":         {Data: []byte(""), Mode: fs.ModeSymlink | 0o777},
		"root/long":          {Data: []byte("/root/" + strings.Repeat("a", maxLinkTarget)), Mode: fs.ModeSymlink | 0o777},
		"outside":            {Data: []byte("x"), Mode: 0o644},
	}
	f := dialTo(t, start(t, m, nil), "/root")
	for name, want := range map[string]string{
		"a/file.txt":            "deep",
		"b/file.txt":            "deep",
		"rootself/a/file.txt":   "deep",
		"rootdot/real/file.txt": "deep",
	} {
		got, err := f.ReadFile(name)
		if err != nil || string(got) != want {
			t.Errorf("ReadFile(%q) = %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"c", "empty", "long", "rootself/../outside"} {
		if _, err := f.ReadFile(name); err == nil {
			t.Errorf("ReadFile(%q) succeeded", name)
		}
	}
	// Absolute links with a root of "/": everything is inside.
	g := dialTo(t, start(t, m, nil), "/")
	if got, err := g.ReadFile("root/rootself/a/file.txt"); err != nil || string(got) != "deep" {
		t.Errorf("root / : %q, %v", got, err)
	}
}

func TestExpandTarget(t *testing.T) {
	t.Parallel()
	f := &FS{root: "/srv/music"}
	tests := []struct {
		target string
		elems  []string
		abs    bool
		err    bool
	}{
		{"a/b", []string{"a", "b"}, false, false},
		{"../a", []string{"..", "a"}, false, false},
		{"/srv/music", nil, true, false},
		{"/srv/music/", nil, true, false},
		{"/srv/music/x/../y", []string{"y"}, true, false},
		{"/srv/musical", nil, true, true},
		{"/srv", nil, true, true},
		{"/srv/music/../other", nil, true, true},
		{"", nil, false, true},
		{"a\x00b", nil, false, true},
	}
	for _, tt := range tests {
		elems, abs, err := f.expandTarget(tt.target)
		if tt.err != (err != nil) || (!tt.err && (abs != tt.abs || strings.Join(elems, "/") != strings.Join(tt.elems, "/"))) {
			t.Errorf("expandTarget(%q) = %v, %v, %v", tt.target, elems, abs, err)
		}
		if tt.err && !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("expandTarget(%q) error %v does not match ErrInvalid", tt.target, err)
		}
	}
	root := &FS{root: "/"}
	if elems, abs, err := root.expandTarget("/a/b"); err != nil || !abs || strings.Join(elems, "/") != "a/b" {
		t.Errorf("root /: %v, %v, %v", elems, abs, err)
	}
	if elems, abs, err := root.expandTarget("/"); err != nil || !abs || len(elems) != 0 {
		t.Errorf("root / of /: %v, %v, %v", elems, abs, err)
	}
}

func TestJoin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		root  string
		elems []string
		want  string
	}{
		{"/", nil, "/"}, {"/", []string{"a", "b"}, "/a/b"}, {"/x", nil, "/x"}, {"/x", []string{"a"}, "/x/a"},
	} {
		if got := (&FS{root: tt.root}).join(tt.elems); got != tt.want {
			t.Errorf("join(%q, %v) = %q, want %q", tt.root, tt.elems, got, tt.want)
		}
	}
}
