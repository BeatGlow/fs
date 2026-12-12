package fs

import (
	"context"
	"errors"
	"iter"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"
)

// metaFS counts the calls that reach the wrapped file system.
type metaFS struct {
	*Memory

	stats, dirs, files, opens atomic.Int64
	closed                    atomic.Bool
}

func newMetaFS(files map[string][]byte) *metaFS { return &metaFS{Memory: NewMemory(files)} }

func (c *metaFS) Stat(name string) (FileInfo, error) { return c.StatContext(noCtx, name) }

func (c *metaFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	c.stats.Add(1)
	return c.Memory.StatContext(ctx, name)
}

func (c *metaFS) ReadDir(name string) ([]DirEntry, error) { return c.ReadDirContext(noCtx, name) }

func (c *metaFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	c.dirs.Add(1)
	return c.Memory.ReadDirContext(ctx, name)
}

func (c *metaFS) ReadFile(name string) ([]byte, error) { return c.ReadFileContext(noCtx, name) }

func (c *metaFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	c.files.Add(1)
	return c.Memory.ReadFileContext(ctx, name)
}

func (c *metaFS) OpenContext(ctx context.Context, name string) (File, error) {
	c.opens.Add(1)
	return c.Memory.OpenContext(ctx, name)
}

func (c *metaFS) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *metaFS) calls() int64 { return c.stats.Load() + c.dirs.Load() }

func cacheTestFiles() map[string][]byte {
	return map[string][]byte{
		"music/a.flac":      []byte("aaaa"),
		"music/live/b.flac": []byte("bbbbbb"),
		"notes.txt":         []byte("hello"),
	}
}

// scanTree lists every directory below name and stats every entry, as a
// library scanner does, and returns the paths it saw.
func scanTree(t *testing.T, f FS, name string) []string {
	t.Helper()
	var seen []string
	entries, err := f.ReadDirContext(nil, name) //nolint:staticcheck // a nil context is valid here
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", name, err)
	}
	for _, e := range entries {
		p := name + "/" + e.Name()
		if name == "." {
			p = e.Name()
		}
		if _, err := f.StatContext(nil, p); err != nil { //nolint:staticcheck // a nil context is valid here
			t.Fatalf("Stat(%q): %v", p, err)
		}
		seen = append(seen, p)
		if e.IsDir() {
			seen = append(seen, scanTree(t, f, p)...)
		}
	}
	return seen
}

type cacheMaker struct {
	name string
	make func(t *testing.T) Cache
}

func cacheMakers() []cacheMaker {
	return []cacheMaker{
		{"memory", func(*testing.T) Cache { return NewMemoryCache(1000) }},
		{"disk", func(t *testing.T) Cache {
			c, err := NewDiskCache(t.TempDir(), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}},
	}
}

func TestCachedScanWithinTTLMakesNoCalls(t *testing.T) {
	t.Parallel()
	for _, cm := range cacheMakers() {
		t.Run(cm.name, func(t *testing.T) {
			t.Parallel()
			c := cm.make(t)
			synctest.Test(t, func(t *testing.T) {
				inner := newMetaFS(cacheTestFiles())
				f := Cached(inner, c, time.Minute, WithCacheKey("lib"))

				first := scanTree(t, f, ".")
				afterFirst := inner.calls()
				if afterFirst == 0 {
					t.Fatal("first scan made no calls to the inner FS")
				}

				time.Sleep(30 * time.Second)
				second := scanTree(t, f, ".")
				if got := inner.calls(); got != afterFirst {
					t.Errorf("second scan inside the TTL made %d calls, want 0", got-afterFirst)
				}
				if strings.Join(first, ",") != strings.Join(second, ",") {
					t.Errorf("second scan = %v, want %v", second, first)
				}

				time.Sleep(31 * time.Second) // 61s since the first scan
				scanTree(t, f, ".")
				if got := inner.calls(); got <= afterFirst {
					t.Errorf("scan after the TTL made no calls, total %d", got)
				}
			})
		})
	}
}

func TestCachedServesStoredMetadata(t *testing.T) {
	t.Parallel()
	for _, cm := range cacheMakers() {
		t.Run(cm.name, func(t *testing.T) {
			t.Parallel()
			inner := newMetaFS(cacheTestFiles())
			f := Cached(inner, cm.make(t), time.Hour, WithCacheKey("lib"))

			want, err := inner.Stat("music/a.flac")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Stat(f, "music/a.flac"); err != nil {
				t.Fatal(err)
			}
			got, err := Stat(f, "music/a.flac") // hit
			if err != nil {
				t.Fatal(err)
			}
			if got.Name() != want.Name() || got.Size() != want.Size() || got.Mode() != want.Mode() ||
				!got.ModTime().Equal(want.ModTime()) {
				t.Errorf("cached info = %v, want %v", got, want)
			}
			if ti, ok := got.(TypedFileInfo); !ok || ti.FSType() != "memory" {
				t.Errorf("cached info FSType = %v, want memory", got)
			}
			if n := inner.stats.Load(); n != 2 { // our own Stat above and one miss
				t.Errorf("inner Stat calls = %d, want 2", n)
			}
		})
	}
}

func TestCachedErrorsAreNotCached(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		call func(f FS) error
		n    func(c *metaFS) int64
	}{
		{"stat", func(f FS) error { _, err := Stat(f, "missing"); return err }, func(c *metaFS) int64 { return c.stats.Load() }},
		{"readdir", func(f FS) error { _, err := ReadDir(f, "missing"); return err }, func(c *metaFS) int64 { return c.dirs.Load() }},
		{"readdir of a file", func(f FS) error { _, err := ReadDir(f, "notes.txt"); return err }, func(c *metaFS) int64 { return c.dirs.Load() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inner := newMetaFS(cacheTestFiles())
			f := Cached(inner, NewMemoryCache(100), time.Hour, WithCacheKey("lib"))
			for range 3 {
				if err := tt.call(f); err == nil {
					t.Fatal("got nil error")
				}
			}
			if got := tt.n(inner); got != 3 {
				t.Errorf("inner calls = %d, want 3", got)
			}
		})
	}
}

func TestCachedOpenAndReadFileReachInner(t *testing.T) {
	t.Parallel()
	inner := newMetaFS(cacheTestFiles())
	f := Cached(inner, NewMemoryCache(100), time.Hour, WithCacheKey("lib"))
	// Fill the cache first, so a cached answer would be available.
	scanTree(t, f, ".")

	for range 3 {
		b, err := f.ReadFileContext(nil, "notes.txt") //nolint:staticcheck // a nil context is valid here
		if err != nil || string(b) != "hello" {
			t.Fatalf("ReadFile = %q, %v", b, err)
		}
		file, err := f.OpenContext(nil, "notes.txt") //nolint:staticcheck // a nil context is valid here
		if err != nil {
			t.Fatal(err)
		}
		_ = file.Close()
	}
	if got := inner.files.Load(); got != 3 {
		t.Errorf("inner ReadFile calls = %d, want 3", got)
	}
	if got := inner.opens.Load(); got != 3 {
		t.Errorf("inner Open calls = %d, want 3", got)
	}
}

func TestCachedStatOfCanceledContext(t *testing.T) {
	t.Parallel()
	f := Cached(newMetaFS(cacheTestFiles()), NewMemoryCache(100), time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.StatContext(ctx, "notes.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("StatContext err = %v, want context.Canceled", err)
	}
	if _, err := f.ReadDirContext(ctx, "."); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadDirContext err = %v, want context.Canceled", err)
	}
}

func TestInvalidateCached(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		invalid   string
		wantStat  int64 // extra inner Stat calls when scanning again
		wantDirs  int64 // extra inner ReadDir calls
		wantNoOps bool
	}{
		{name: "file drops its stat and its parent", invalid: "music/a.flac", wantStat: 2, wantDirs: 1},
		{name: "directory drops itself and its parent", invalid: "music/live", wantStat: 2, wantDirs: 2},
		{name: "root", invalid: ".", wantStat: 0, wantDirs: 1},
		{name: "invalid path does nothing", invalid: "../x", wantNoOps: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inner := newMetaFS(cacheTestFiles())
			f := Cached(inner, NewMemoryCache(1000), time.Hour, WithCacheKey("lib"))
			scanTree(t, f, ".")
			stats, dirs := inner.stats.Load(), inner.dirs.Load()

			InvalidateCached(f, tt.invalid)
			scanTree(t, f, ".")

			if got := inner.stats.Load() - stats; got != tt.wantStat {
				t.Errorf("extra Stat calls = %d, want %d", got, tt.wantStat)
			}
			if got := inner.dirs.Load() - dirs; got != tt.wantDirs {
				t.Errorf("extra ReadDir calls = %d, want %d", got, tt.wantDirs)
			}
		})
	}
}

func TestInvalidateCachedIgnoresOtherFileSystems(t *testing.T) {
	t.Parallel()
	InvalidateCached(NewMemory(nil), "a") // must not panic
}

func TestCachedKeysKeepFileSystemsApart(t *testing.T) {
	t.Parallel()
	u := func(s string) *url.URL {
		p, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := []struct {
		name       string
		optA, optB CacheOption
		wantShared bool
	}{
		{"different keys", WithCacheKey("a"), WithCacheKey("b"), false},
		{"same key", WithCacheKey("a"), WithCacheKey("a"), true},
		{"different urls", WithCacheURL(u("smb://nas/music")), WithCacheURL(u("smb://nas2/music")), false},
		{"different users", WithCacheURL(u("smb://al@nas/music")), WithCacheURL(u("smb://bo@nas/music")), false},
		{"different queries", WithCacheURL(u("smb://nas/music?x=1")), WithCacheURL(u("smb://nas/music?x=2")), false},
		{"same url different passwords", WithCacheURL(u("smb://al:one@nas/m")), WithCacheURL(u("smb://al:two@nas/m")), true},
		{"no key", nil, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cache := NewMemoryCache(100)
			a := newMetaFS(map[string][]byte{"f": []byte("1")})
			b := newMetaFS(map[string][]byte{"f": []byte("22")})
			fa := Cached(a, cache, time.Hour, tt.optA)
			fb := Cached(b, cache, time.Hour, tt.optB)

			ia, err := Stat(fa, "f")
			if err != nil {
				t.Fatal(err)
			}
			ib, err := Stat(fb, "f")
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantShared {
				if ib.Size() != ia.Size() {
					t.Errorf("b saw size %d, want a's %d", ib.Size(), ia.Size())
				}
				return
			}
			if ia.Size() != 1 || ib.Size() != 2 {
				t.Errorf("sizes = %d and %d, want 1 and 2", ia.Size(), ib.Size())
			}
		})
	}
}

func TestCachedKeyIncludesType(t *testing.T) {
	t.Parallel()
	cache := NewMemoryCache(100)
	a := Wrap("one", fstest.MapFS{"f": {Data: []byte("1")}})
	b := Wrap("two", fstest.MapFS{"f": {Data: []byte("22")}})
	fa := Cached(a, cache, time.Hour, WithCacheKey("k"))
	fb := Cached(b, cache, time.Hour, WithCacheKey("k"))
	ia, _ := Stat(fa, "f")
	ib, _ := Stat(fb, "f")
	if ia.Size() != 1 || ib.Size() != 2 {
		t.Errorf("sizes = %d and %d, want 1 and 2", ia.Size(), ib.Size())
	}
}

func TestWithCacheURLRemovesPassword(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in, want string
	}{
		{"password", "smb://al:s3cret@nas/music", "smb://al@nas/music"},
		{"fragment", "smb://nas/music#frag", "smb://nas/music"},
		{"query kept", "sftp://al:pw@nas/m?x=1", "sftp://al@nas/m?x=1"},
		{"no userinfo", "http://nas/m", "http://nas/m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			var cfg cacheConfig
			WithCacheURL(u)(&cfg)
			if cfg.key != tt.want {
				t.Errorf("key = %q, want %q", cfg.key, tt.want)
			}
			if strings.Contains(cfg.key, "s3cret") || strings.Contains(cfg.key, ":pw") {
				t.Errorf("key %q contains the password", cfg.key)
			}
			if u.String() != tt.in {
				t.Errorf("WithCacheURL changed its argument: %q", u)
			}
		})
	}
	cfg := cacheConfig{key: "kept"}
	WithCacheURL(nil)(&cfg)
	if cfg.key != "kept" {
		t.Errorf("nil URL changed the key to %q", cfg.key)
	}
}

func TestCachedIsOffWithoutCacheOrTTL(t *testing.T) {
	t.Parallel()
	inner := newMetaFS(nil)
	if got := Cached(inner, nil, time.Hour); got != FS(inner) {
		t.Error("nil cache did not return the file system itself")
	}
	if got := Cached(inner, NewMemoryCache(1), 0); got != FS(inner) {
		t.Error("zero ttl did not return the file system itself")
	}
	if got := Cached(inner, NewMemoryCache(1), -time.Second); got != FS(inner) {
		t.Error("negative ttl did not return the file system itself")
	}
}

func TestCachedTreatsFutureEntryAsStale(t *testing.T) {
	t.Parallel()
	cache := NewMemoryCache(10)
	inner := newMetaFS(map[string][]byte{"f": []byte("1")})
	f := Cached(inner, cache, time.Hour, WithCacheKey("k")).(*cachedFS)
	fi, _ := inner.Stat("f")
	cache.PutStat(f.id, "f", fi, time.Now().Add(24*time.Hour))
	before := inner.stats.Load()
	if _, err := Stat(f, "f"); err != nil {
		t.Fatal(err)
	}
	if inner.stats.Load() != before+1 {
		t.Error("an entry stored in the future was served")
	}
}

func TestCachedForwardsOptionalInterfaces(t *testing.T) {
	t.Parallel()
	inner := newMetaFS(cacheTestFiles())
	cache := NewMemoryCache(100)
	f := Cached(inner, cache, time.Hour, WithCacheKey("lib"))

	if _, ok := f.(StatFS); !ok {
		t.Error("cached FS is not a StatFS")
	}
	if _, ok := f.(ReadDirFS); !ok {
		t.Error("cached FS is not a ReadDirFS")
	}
	if _, ok := f.(ReadFileFS); !ok {
		t.Error("cached FS is not a ReadFileFS")
	}
	if _, ok := f.(TypedStatFS); !ok {
		t.Error("cached FS is not a TypedStatFS")
	}
	if got := f.Type(); got != "memory" {
		t.Errorf("Type = %q, want memory", got)
	}

	sf, ok := f.(SubFS)
	if !ok {
		t.Fatal("cached FS is not a SubFS")
	}
	sub, err := sf.Sub("music")
	if err != nil {
		t.Fatal(err)
	}
	cs, ok := sub.(*cachedFS)
	if !ok {
		t.Fatalf("Sub returned %T, want a cached FS", sub)
	}
	if cs.id == f.(*cachedFS).id {
		t.Error("Sub shares the parent's cache identity")
	}
	if cs.cache != cache {
		t.Error("Sub does not share the cache")
	}
	if fi, err := Stat(cs, "a.flac"); err != nil || fi.Size() != 4 {
		t.Errorf("Sub Stat = %v, %v", fi, err)
	}
	if _, err := sf.Sub("../x"); err == nil {
		t.Error("Sub of an invalid path succeeded")
	}
	if same, err := sf.Sub("."); err != nil || same != f {
		t.Errorf("Sub(.) = %v, %v; want the same FS", same, err)
	}

	c, ok := f.(interface{ Close() error })
	if !ok {
		t.Fatal("cached FS has no Close")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !inner.closed.Load() {
		t.Error("Close did not reach the inner file system")
	}
	// A wrapped FS without Close is fine.
	plain := Cached(NewMemory(nil), cache, time.Hour).(interface{ Close() error })
	if err := plain.Close(); err != nil {
		t.Errorf("Close without inner Close = %v", err)
	}
}

func TestCachedPlainMethodsMatchContextMethods(t *testing.T) {
	t.Parallel()
	f := Cached(newMetaFS(cacheTestFiles()), NewMemoryCache(100), time.Hour, WithCacheKey("lib"))

	if b, err := f.(ReadFileFS).ReadFile("notes.txt"); err != nil || string(b) != "hello" {
		t.Errorf("ReadFile = %q, %v", b, err)
	}
	for range 2 { // a miss, then a hit
		fi, err := f.(TypedStatFS).StatTyped("music")
		if err != nil || !fi.IsDir() || fi.FSType() != "memory" {
			t.Errorf("StatTyped = %v, %v", fi, err)
		}
		des, err := f.(ReadDirFS).ReadDir("music")
		if err != nil || len(des) != 2 {
			t.Fatalf("ReadDir = %v, %v", des, err)
		}
		if !des[1].IsDir() || des[1].Type() != ModeDir || des[0].Type() != 0 {
			t.Errorf("entry types = %v, %v", des[0].Type(), des[1].Type())
		}
		if s := des[0].(interface{ String() string }).String(); !strings.Contains(s, "a.flac") {
			t.Errorf("entry String = %q", s)
		}
	}
}

// watchPingFS is a metaFS that can also watch and ping, to check that the
// cache wrapper does not hide those methods.
type watchPingFS struct {
	*metaFS
	pinged bool
}

func (w *watchPingFS) Watch(_ context.Context, dir string) iter.Seq2[Change, error] {
	return func(yield func(Change, error) bool) {
		yield(Change{Kind: ChangeCreated, Path: dir + "/new.flac"}, nil)
	}
}

func (w *watchPingFS) Ping(context.Context) error {
	w.pinged = true
	return nil
}

func TestCachedForwardsWatchAndPing(t *testing.T) {
	t.Parallel()
	inner := &watchPingFS{metaFS: newMetaFS(cacheTestFiles())}
	f := Cached(inner, NewMemoryCache(100), time.Hour, WithCacheKey("lib"))

	var got []Change
	for c, err := range Watch(t.Context(), f, "music") {
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
		got = append(got, c)
	}
	if want := []Change{{Kind: ChangeCreated, Path: "music/new.flac"}}; !slices.Equal(got, want) {
		t.Errorf("Watch = %v, want %v", got, want)
	}
	if err := Ping(t.Context(), f); err != nil || !inner.pinged {
		t.Errorf("Ping = %v, inner pinged %v", err, inner.pinged)
	}

	// Without the methods on the wrapped FS, both report ErrUnsupported.
	plain := Cached(newMetaFS(cacheTestFiles()), NewMemoryCache(100), time.Hour, WithCacheKey("plain"))
	for _, err := range Watch(t.Context(), plain, ".") {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("Watch on a plain FS: %v, want ErrUnsupported", err)
		}
	}
	if err := Ping(t.Context(), plain); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Ping on a plain FS: %v, want ErrUnsupported", err)
	}
}
