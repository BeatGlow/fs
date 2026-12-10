package fs

import (
	"context"
	"errors"
	"fmt"
	iofs "io/fs"
	"slices"
	"testing"
)

var errWalkTest = errors.New("walk test")

// failDirFS is a Memory whose listing of dir fails with errWalkTest. Its
// plain ReadDir fails too, so that io/fs.WalkDir sees the same tree.
type failDirFS struct {
	*Memory
	dir string
}

func (f failDirFS) ReadDir(name string) ([]DirEntry, error) { return f.ReadDirContext(noCtx, name) }

func (f failDirFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if name == f.dir {
		return nil, &PathError{Op: "readdir", Path: name, Err: errWalkTest}
	}
	return f.Memory.ReadDirContext(ctx, name)
}

// walkLog records the calls to a WalkDirFunc as "path" or "path!err".
func walkLog(seen *[]string, ret func(string, error) error) WalkDirFunc {
	return func(p string, _ DirEntry, err error) error {
		if err != nil {
			*seen = append(*seen, p+"!"+err.Error())
		} else {
			*seen = append(*seen, p)
		}
		return ret(p, err)
	}
}

// TestWalkDirContextMatchesIOFS checks that WalkDirContext calls fn exactly
// as io/fs.WalkDir does and returns the same error.
func TestWalkDirContextMatchesIOFS(t *testing.T) {
	t.Parallel()
	tree := map[string][]byte{
		"a.txt":         []byte("a"),
		"sub/b.txt":     []byte("b"),
		"sub/c.txt":     []byte("c"),
		"sub/deep/d.md": []byte("d"),
		"z/e.txt":       []byte("e"),
	}
	returns := func(at string, err error) func(string, error) error {
		return func(p string, _ error) error {
			if p == at {
				return err
			}
			return nil
		}
	}
	tests := []struct {
		name string
		fsys FS
		root string
		ret  func(string, error) error
		want []string
	}{
		{
			name: "full walk",
			fsys: NewMemory(tree),
			root: ".",
			ret:  returns("", nil),
			want: []string{".", "a.txt", "sub", "sub/b.txt", "sub/c.txt", "sub/deep", "sub/deep/d.md", "z", "z/e.txt"},
		},
		{
			name: "sub root",
			fsys: NewMemory(tree),
			root: "sub/deep",
			ret:  returns("", nil),
			want: []string{"sub/deep", "sub/deep/d.md"},
		},
		{
			name: "file root",
			fsys: NewMemory(tree),
			root: "a.txt",
			ret:  returns("", nil),
			want: []string{"a.txt"},
		},
		{
			name: "SkipDir on directory",
			fsys: NewMemory(tree),
			root: ".",
			ret:  returns("sub", SkipDir),
			want: []string{".", "a.txt", "sub", "z", "z/e.txt"},
		},
		{
			name: "SkipDir on file skips its siblings",
			fsys: NewMemory(tree),
			root: ".",
			ret:  returns("sub/b.txt", SkipDir),
			want: []string{".", "a.txt", "sub", "sub/b.txt", "z", "z/e.txt"},
		},
		{
			name: "SkipDir on root",
			fsys: NewMemory(tree),
			root: ".",
			ret:  returns(".", SkipDir),
			want: []string{"."},
		},
		{
			name: "SkipAll",
			fsys: NewMemory(tree),
			root: ".",
			ret:  returns("sub/c.txt", SkipAll),
			want: []string{".", "a.txt", "sub", "sub/b.txt", "sub/c.txt"},
		},
		{
			name: "fn error stops the walk",
			fsys: NewMemory(tree),
			root: ".",
			ret:  returns("sub/b.txt", errWalkTest),
			want: []string{".", "a.txt", "sub", "sub/b.txt"},
		},
		{
			name: "missing root",
			fsys: NewMemory(tree),
			root: "nope",
			ret:  func(_ string, err error) error { return err },
			want: []string{"nope!stat nope: file does not exist"},
		},
		{
			name: "readdir error ignored by fn",
			fsys: failDirFS{NewMemory(tree), "sub"},
			root: ".",
			ret:  returns("", nil),
			want: []string{".", "a.txt", "sub", "sub!readdir sub: walk test", "z", "z/e.txt"},
		},
		{
			name: "readdir error returned by fn",
			fsys: failDirFS{NewMemory(tree), "sub"},
			root: ".",
			ret:  func(_ string, err error) error { return err },
			want: []string{".", "a.txt", "sub", "sub!readdir sub: walk test"},
		},
		{
			name: "readdir error skipped by fn",
			fsys: failDirFS{NewMemory(tree), "sub"},
			root: ".",
			ret: func(_ string, err error) error {
				if err != nil {
					return SkipDir
				}
				return nil
			},
			want: []string{".", "a.txt", "sub", "sub!readdir sub: walk test", "z", "z/e.txt"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got, std []string
			err := WalkDirContext(context.Background(), tt.fsys, tt.root, walkLog(&got, tt.ret))
			stdErr := iofs.WalkDir(tt.fsys, tt.root, walkLog(&std, tt.ret))
			if !slices.Equal(got, tt.want) {
				t.Errorf("WalkDirContext visited %q; want %q", got, tt.want)
			}
			if !slices.Equal(got, std) {
				t.Errorf("WalkDirContext visited %q; io/fs.WalkDir visited %q", got, std)
			}
			if fmt.Sprint(err) != fmt.Sprint(stdErr) {
				t.Errorf("WalkDirContext error = %v; io/fs.WalkDir error = %v", err, stdErr)
			}
		})
	}
}

// TestWalkDirIsWalkDirContext checks that the plain WalkDir walks every
// fixture FS like io/fs.WalkDir.
func TestWalkDirIsWalkDirContext(t *testing.T) {
	t.Parallel()
	all := func(string, error) error { return nil }
	for _, fx := range fixtures(t) {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			var got, std []string
			if err := WalkDir(fx.fsys, ".", walkLog(&got, all)); err != nil {
				t.Fatalf("WalkDir error = %v", err)
			}
			if err := iofs.WalkDir(fx.fsys, ".", walkLog(&std, all)); err != nil {
				t.Fatalf("io/fs.WalkDir error = %v", err)
			}
			if !slices.Equal(got, std) || len(got) < 3 {
				t.Errorf("WalkDir visited %q; io/fs.WalkDir visited %q", got, std)
			}
		})
	}
}

type walkCtxKey struct{}

// cancelFS records the context of each call and cancels the walk when it
// lists cancelAt.
type cancelFS struct {
	*Memory
	cancelAt string
	cancel   context.CancelFunc
	ctxs     *[]context.Context
}

func (f cancelFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	*f.ctxs = append(*f.ctxs, ctx)
	return f.Memory.StatContext(ctx, name)
}

func (f cancelFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	*f.ctxs = append(*f.ctxs, ctx)
	if name == f.cancelAt {
		f.cancel()
		return nil, &PathError{Op: "readdir", Path: name, Err: ctx.Err()}
	}
	return f.Memory.ReadDirContext(ctx, name)
}

func TestWalkDirContextCancel(t *testing.T) {
	t.Parallel()
	tree := map[string][]byte{"a.txt": nil, "sub/b.txt": nil, "z/c.txt": nil}
	tests := []struct {
		name     string
		cancelAt string // walked path whose fn call cancels the walk
		listAt   string // directory whose listing cancels the walk
		want     []string
	}{
		{
			name:     "already canceled",
			cancelAt: "-",
			want:     nil,
		},
		{
			name:     "canceled in fn on a file",
			cancelAt: "a.txt",
			want:     []string{".", "a.txt"},
		},
		{
			name:     "canceled in fn on a directory",
			cancelAt: "sub",
			want:     []string{".", "a.txt", "sub"},
		},
		{
			name:   "canceled during a listing",
			listAt: "sub",
			want:   []string{".", "a.txt", "sub"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), walkCtxKey{}, tt.name))
			defer cancel()
			if tt.cancelAt == "-" {
				cancel()
			}
			var ctxs []context.Context
			fsys := cancelFS{Memory: NewMemory(tree), cancelAt: tt.listAt, cancel: cancel, ctxs: &ctxs}
			var seen []string
			err := WalkDirContext(ctx, fsys, ".", func(p string, _ DirEntry, err error) error {
				if err != nil {
					t.Errorf("fn(%q) called with error %v", p, err)
				}
				seen = append(seen, p)
				if p == tt.cancelAt {
					cancel()
				}
				return nil // must not hide the cancellation
			})
			wantCanceled(t, "WalkDirContext", err)
			if !slices.Equal(seen, tt.want) {
				t.Errorf("visited %q; want %q", seen, tt.want)
			}
			for i, c := range ctxs {
				if c.Value(walkCtxKey{}) != tt.name {
					t.Errorf("call %d got a context without the caller's value", i)
				}
			}
		})
	}
}
