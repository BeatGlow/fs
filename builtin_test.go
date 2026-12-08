package fs

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestOpenFile(t *testing.T) {
	t.Parallel()
	dir := populate(t)
	ctx := context.Background()
	tests := []struct {
		name    string
		uri     string
		wantErr string
	}{
		{"triple-slash", "file://" + dir, ""},
		{"localhost", "file://localhost" + dir, ""},
		{"other host", "file://otherhost/x", "otherhost"},
		{"missing dir", "file://" + dir + "/nope", "no such file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, err := Open(ctx, tt.uri)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if f.Type() != "file" {
				t.Errorf("Type = %q", f.Type())
			}
			b, err := ReadFile(f, "sub/b.txt")
			if err != nil || string(b) != "bravo" {
				t.Errorf("ReadFile = %q, %v", b, err)
			}
			if _, err := f.Open("../x"); err == nil {
				t.Error("escape allowed")
			}
			_ = f.(*Root).Close()
		})
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Open(cctx, "file://"+dir); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled ctx: %v", err)
	}
}

func TestOpenMemory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, err := Open(ctx, "memory://")
	if err != nil || a.Type() != "memory" {
		t.Fatalf("anon: %v %v", a, err)
	}
	b, _ := Open(ctx, "memory://")
	if a == b {
		t.Error("anonymous instances shared")
	}
	n1, err := Open(ctx, "memory://builtin-shared")
	if err != nil {
		t.Fatal(err)
	}
	n2, _ := Open(ctx, "MEMORY://builtin-shared")
	if n1 != n2 {
		t.Error("named instances differ")
	}
	other, _ := Open(ctx, "memory://builtin-other")
	if other == n1 {
		t.Error("different names share")
	}

	m := NewMemory(map[string][]byte{"hello": []byte("world")})
	RegisterMemory("builtin-published", m)
	got, err := Open(ctx, "memory://builtin-published")
	if err != nil || got != FS(m) {
		t.Fatalf("published: %v %v", got, err)
	}
	b2, err := ReadFile(got, "hello")
	if err != nil || string(b2) != "world" {
		t.Errorf("ReadFile = %q %v", b2, err)
	}
}

func TestRegisterMemoryPanics(t *testing.T) {
	t.Parallel()
	for name, fn := range map[string]func(){
		"empty name": func() { RegisterMemory("", NewMemory(nil)) },
		"nil":        func() { RegisterMemory("x", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			fn()
		})
	}
}

func TestOpenUnknownAndKinds(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"nosuchkind://x", "/just/a/path"} {
		if _, err := Open(context.Background(), uri); !errors.Is(err, ErrUnknownKind) {
			t.Errorf("Open(%q) = %v", uri, err)
		}
	}
	kinds := Kinds()
	for _, k := range []string{"file", "memory"} {
		if !slices.Contains(kinds, k) {
			t.Errorf("Kinds %v missing %q", kinds, k)
		}
	}
}

// TestOpenM1NoSecretInErrors checks that errors from Open never echo a URL
// password.
func TestOpenM1NoSecretInErrors(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{
		"webdav://bob:s3cret@host:bad/x",
		"file://bob:s3cret@evil/",
		"nosuchkind://bob:s3cret@host/",
	} {
		_, err := Open(context.Background(), uri)
		if err == nil {
			t.Fatalf("Open(%q) succeeded", uri)
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("Open(%q) error leaks password: %v", uri, err)
		}
	}
}

// TestLocalPathL3 checks the Windows file URI path rules on every platform.
func TestLocalPathL3(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, goos, in, want string
		wantErr              bool
	}{
		{"unix", "linux", "/var/data", "/var/data", false},
		{"empty", "linux", "", "", true},
		{"drive", "windows", "/C:/dir/sub", `C:\dir\sub`, false},
		{"drive root", "windows", "/c:/", `c:\`, false},
		{"unc slashes", "windows", "//host/share/x", "", true},
		{"unc backslashes", "windows", `\\host\share`, "", true},
		{"mixed unc", "windows", `/\host\share`, "", true},
		{"bare drive", "windows", "/C:", "", true},
		{"drive relative", "windows", "/C:dir", "", true},
		{"no drive", "windows", "/dir/sub", "", true},
		{"ads", "windows", "/C:/dir:stream", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := localPath(tt.goos, tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("localPath(%q, %q) = %q, %v; want %q, err=%v", tt.goos, tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}
