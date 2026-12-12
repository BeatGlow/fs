package fs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newTestDisk(t *testing.T, dir string, maxBytes int64) (*diskCache, string) {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	c, err := NewDiskCache(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.(*diskCache), dir
}

func diskFiles(t *testing.T, dir string) map[string]int64 {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, de := range des {
		fi, err := de.Info()
		if err != nil {
			t.Fatal(err)
		}
		out[de.Name()] = fi.Size()
	}
	return out
}

func entryPath(dir string, kind byte, id, name string) string {
	_, file := diskKey(kind, id, name)
	return filepath.Join(dir, file)
}

func TestNewDiskCacheRejectsBadArguments(t *testing.T) {
	t.Parallel()
	for _, n := range []int64{0, -1} {
		if _, err := NewDiskCache(t.TempDir(), n); !errors.Is(err, ErrInvalid) {
			t.Errorf("maxBytes %d: err = %v, want ErrInvalid", n, err)
		}
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDiskCache(filepath.Join(file, "sub"), 100); err == nil {
		t.Error("a directory below a file was accepted")
	}
}

func TestDefaultCacheDir(t *testing.T) {
	t.Parallel()
	if d := DefaultCacheDir(); d != "" && !strings.HasSuffix(filepath.ToSlash(d), "beatglow-fs/metadata") {
		t.Errorf("DefaultCacheDir = %q", d)
	}
}

func TestDiskCacheRoundTripSurvivesReopen(t *testing.T) {
	t.Parallel()
	c, dir := newTestDisk(t, "", 1<<20)
	at := time.Unix(1_700_000_123, 456).UTC()
	info := cachedInfo{name: "a.flac", size: 42, mode: 0o640, mod: time.Unix(1_600_000_000, 99).UTC(), kind: "smb"}
	c.PutStat("id", "m/a.flac", info, at)
	c.PutDir("id", "m", testDir("a.flac", "b.flac"), at)

	check := func(t *testing.T, c Cache) {
		t.Helper()
		fi, gotAt, ok := c.GetStat("id", "m/a.flac")
		if !ok || !gotAt.Equal(at) {
			t.Fatalf("GetStat = %v, %v, %v", fi, gotAt, ok)
		}
		got := newCachedInfo(fi)
		if got != info {
			t.Errorf("info = %+v, want %+v", got, info)
		}
		if ti, ok := fi.(TypedFileInfo); !ok || ti.FSType() != "smb" {
			t.Errorf("FSType lost: %v", fi)
		}
		des, gotAt, ok := c.GetDir("id", "m")
		if !ok || !gotAt.Equal(at) || len(des) != 2 || des[0].Name() != "a.flac" || des[1].Name() != "b.flac" {
			t.Errorf("GetDir = %v, %v, %v", des, gotAt, ok)
		}
		if _, _, ok := c.GetStat("other", "m/a.flac"); ok {
			t.Error("entry found under another id")
		}
		if _, _, ok := c.GetDir("id", "m/a.flac"); ok {
			t.Error("stat found as listing")
		}
	}
	check(t, c)

	reopened, _ := newTestDisk(t, dir, 1<<20)
	check(t, reopened)
	reopened.mu.Lock()
	defer reopened.mu.Unlock()
	if len(reopened.items) != 2 {
		t.Errorf("reopened index has %d entries, want 2", len(reopened.items))
	}
}

func TestDiskCacheInvalidate(t *testing.T) {
	t.Parallel()
	c, dir := newTestDisk(t, "", 1<<20)
	c.PutStat("id", "a", testInfo("a", 1), time.Now())
	c.PutDir("id", "a", testDir("x"), time.Now())
	c.PutStat("id", "b", testInfo("b", 1), time.Now())
	c.Invalidate("id", "a")
	if n := len(diskFiles(t, dir)); n != 1 {
		t.Errorf("%d files left, want 1", n)
	}
	if _, _, ok := c.GetStat("id", "b"); !ok {
		t.Error("Invalidate removed another name")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) != 1 || c.used <= 0 {
		t.Errorf("index has %d entries, used %d", len(c.items), c.used)
	}
}

func TestDiskCacheSizeBound(t *testing.T) {
	t.Parallel()
	const limit = 2000
	c, dir := newTestDisk(t, "", limit)
	for i := range 200 {
		name := fmt.Sprintf("file-%03d", i)
		c.PutStat("id", name, testInfo(name, int64(i)), time.Now())
		if i%7 == 0 {
			c.PutDir("id", name, testDir("a", "b", "c"), time.Now())
		}
		var total int64
		for f, n := range diskFiles(t, dir) {
			if !isDiskFile(f) {
				t.Fatalf("unexpected file %q", f)
			}
			total += n
		}
		if total > limit {
			t.Fatalf("after %d puts the files use %d bytes, over %d", i+1, total, limit)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used > limit || len(c.items) != c.ll.Len() || len(c.items) == 0 {
		t.Errorf("index: used %d, %d items, %d in list", c.used, len(c.items), c.ll.Len())
	}
}

func TestDiskCacheBoundAppliesAtStart(t *testing.T) {
	t.Parallel()
	big, dir := newTestDisk(t, "", 1<<20)
	for i := range 50 {
		name := fmt.Sprintf("file-%03d", i)
		big.PutStat("id", name, testInfo(name, 1), time.Now())
	}
	var total int64
	for _, n := range diskFiles(t, dir) {
		total += n
	}
	limit := total / 2
	_, _ = newTestDisk(t, dir, limit)
	var after int64
	for _, n := range diskFiles(t, dir) {
		after += n
	}
	if after > limit || after == 0 {
		t.Errorf("files use %d bytes after reopening with limit %d", after, limit)
	}
}

func TestDiskCacheEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	probe, probeDir := newTestDisk(t, "", 1<<20)
	probe.PutStat("id", "a", testInfo("a", 1), time.Now())
	var size int64
	for _, n := range diskFiles(t, probeDir) {
		size = n
	}

	c, _ := newTestDisk(t, "", 3*size)
	put := func(n string) { c.PutStat("id", n, testInfo(n, 1), time.Now()) }
	has := func(n string) bool { _, _, ok := c.GetStat("id", n); return ok }
	put("a")
	put("b")
	put("c")
	if !has("a") {
		t.Fatal("a missing")
	}
	put("d") // evicts b
	for n, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
		if got := has(n); got != want {
			t.Errorf("has(%q) = %v, want %v", n, got, want)
		}
	}
}

func TestDiskCacheEntryLargerThanLimitIsNotStored(t *testing.T) {
	t.Parallel()
	c, dir := newTestDisk(t, "", 200)
	c.PutStat("id", "keep", testInfo("k", 1), time.Now())
	names := make([]string, 50)
	for i := range names {
		names[i] = fmt.Sprintf("entry-%02d", i)
	}
	c.PutDir("id", "big", testDir(names...), time.Now())
	if _, _, ok := c.GetDir("id", "big"); ok {
		t.Error("an entry over maxBytes was stored")
	}
	for f, n := range diskFiles(t, dir) {
		if n > 200 {
			t.Errorf("file %s has %d bytes", f, n)
		}
	}
}

func TestDiskCacheIgnoresAndRemovesBadFiles(t *testing.T) {
	t.Parallel()
	const id, name = "id", "a"
	valid := func(t *testing.T) []byte {
		t.Helper()
		c, dir := newTestDisk(t, "", 1<<20)
		c.PutStat(id, name, testInfo(name, 5), time.Now())
		b, err := os.ReadFile(entryPath(dir, diskKindStat, id, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	reseal := func(b []byte) []byte { // fix the checksum after changing the payload
		out := bytes.Clone(b)
		sum := sha256.Sum256(out[diskHeader:])
		copy(out[len(diskMagic)+1:], sum[:])
		return out
	}
	tests := []struct {
		name   string
		mutate func(b []byte) []byte
	}{
		{"empty", func([]byte) []byte { return nil }},
		{"truncated header", func(b []byte) []byte { return b[:10] }},
		{"truncated payload", func(b []byte) []byte { return b[:len(b)-3] }},
		{"flipped payload byte", func(b []byte) []byte { b[len(b)-1] ^= 0xff; return b }},
		{"flipped checksum byte", func(b []byte) []byte { b[len(diskMagic)+2] ^= 1; return b }},
		{"wrong magic", func(b []byte) []byte { b[0] = 'X'; return b }},
		{"wrong version", func(b []byte) []byte { b[len(diskMagic)] = diskVersion + 1; return b }},
		{"version zero", func(b []byte) []byte { b[len(diskMagic)] = 0; return b }},
		{"trailing bytes", func(b []byte) []byte { return reseal(append(b, 0)) }},
		{"unknown kind", func(b []byte) []byte { b[diskHeader+sha256.Size] = 9; return reseal(b) }},
		{"key of another entry", func(b []byte) []byte { b[diskHeader] ^= 1; return reseal(b) }},
		{"kind of another entry", func(b []byte) []byte { b[diskHeader+sha256.Size] = diskKindDir; return reseal(b) }},
		{"text", func([]byte) []byte { return []byte("not a cache entry at all, just some text") }},
		{"oversized", func([]byte) []byte { return make([]byte, diskMaxFile+1) }},
	}
	for _, tt := range tests {
		for _, reopen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reopen=%v", tt.name, reopen), func(t *testing.T) {
				t.Parallel()
				b := tt.mutate(valid(t))
				c, dir := newTestDisk(t, "", 1<<20)
				p := entryPath(dir, diskKindStat, id, name)
				if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // a path in a test temp dir
					t.Fatal(err)
				}
				if reopen {
					c, _ = newTestDisk(t, dir, 1<<20)
				}
				if fi, _, ok := c.GetStat(id, name); ok {
					t.Fatalf("GetStat accepted a bad file: %v", fi)
				}
				if _, err := os.Lstat(p); !errors.Is(err, ErrNotExist) {
					t.Errorf("bad file was not removed: %v", err)
				}
				// The slot is usable afterwards.
				c.PutStat(id, name, testInfo(name, 9), time.Now())
				if fi, _, ok := c.GetStat(id, name); !ok || fi.Size() != 9 {
					t.Errorf("GetStat after repair = %v, %v", fi, ok)
				}
			})
		}
	}
}

func TestDiskCacheEntryCopiedFromAnotherKeyIsRejected(t *testing.T) {
	t.Parallel()
	c, dir := newTestDisk(t, "", 1<<20)
	c.PutStat("id", "a", testInfo("a", 1), time.Now())
	b, err := os.ReadFile(entryPath(dir, diskKindStat, "id", "a"))
	if err != nil {
		t.Fatal(err)
	}
	p := entryPath(dir, diskKindStat, "id", "b")
	if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // a path in a test temp dir
		t.Fatal(err)
	}
	if fi, _, ok := c.GetStat("id", "b"); ok {
		t.Errorf("an entry of key a answered key b: %v", fi)
	}
	if _, err := os.Lstat(p); !errors.Is(err, ErrNotExist) {
		t.Error("the foreign entry was not removed")
	}
}

func TestDiskCacheDoesNotFollowSymlinks(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	c, dir := newTestDisk(t, "", 1<<20)
	c.PutStat("id", "a", testInfo("a", 1), time.Now())
	target := filepath.Join(t.TempDir(), "elsewhere")
	good, err := os.ReadFile(entryPath(dir, diskKindStat, "id", "a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, good, 0o600); err != nil { //nolint:gosec // a path in a test temp dir
		t.Fatal(err)
	}
	p := entryPath(dir, diskKindStat, "id", "a")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := c.GetStat("id", "a"); ok {
		t.Error("read through a symbolic link")
	}
	if _, err := os.Lstat(p); !errors.Is(err, ErrNotExist) {
		t.Error("the symbolic link was not removed")
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("the link target was touched: %v", err)
	}

	// A link found at start is removed too.
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	newTestDisk(t, dir, 1<<20)
	if _, err := os.Lstat(p); !errors.Is(err, ErrNotExist) {
		t.Error("the symbolic link was not removed at start")
	}
}

func TestDiskCacheLeavesDirectoriesAndForeignFilesAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, file := diskKey(diskKindStat, "id", "a")
	if err := os.Mkdir(filepath.Join(dir, file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := newTestDisk(t, dir, 1<<20)
	if _, _, ok := c.GetStat("id", "a"); ok {
		t.Error("a directory answered a lookup")
	}
	for _, n := range []string{file, "notes.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s was removed: %v", n, err)
		}
	}
}

func TestDiskCacheRemovesOldTempFilesOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	oldTmp := filepath.Join(dir, diskTmp+"old")
	newTmp := filepath.Join(dir, diskTmp+"new")
	for _, p := range []string{oldTmp, newTmp} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(oldTmp, old, old); err != nil {
		t.Fatal(err)
	}
	newTestDisk(t, dir, 1<<20)
	if _, err := os.Lstat(oldTmp); !errors.Is(err, ErrNotExist) {
		t.Error("an old temporary file was kept")
	}
	if _, err := os.Lstat(newTmp); err != nil {
		t.Errorf("a recent temporary file was removed: %v", err)
	}
}

func TestDiskCachePermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}
	dir := filepath.Join(t.TempDir(), "a", "b", "cache")
	c, _ := newTestDisk(t, dir, 1<<20)
	c.PutStat("id", "a", testInfo("a", 1), time.Now())
	c.PutDir("id", "d", testDir("x"), time.Now())

	for p := dir; p != filepath.Dir(filepath.Dir(filepath.Dir(dir))); p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("directory %s has mode %o, want no group or other access", p, perm)
		}
	}
	files := diskFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("%d files, want 2", len(files))
	}
	for f := range files {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("file %s has mode %o, want 600", f, perm)
		}
	}
}

func TestDiskCacheConcurrentUse(t *testing.T) {
	t.Parallel()
	c, _ := newTestDisk(t, "", 4000)
	testCacheHammer(t, c, 6, 120)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used > c.limit || len(c.items) != c.ll.Len() {
		t.Errorf("index: used %d (limit %d), %d items, %d in list", c.used, c.limit, len(c.items), c.ll.Len())
	}
}

func TestDiskCacheSharedDirectoryBetweenInstances(t *testing.T) {
	t.Parallel()
	a, dir := newTestDisk(t, "", 1<<20)
	b, _ := newTestDisk(t, dir, 1<<20)
	a.PutStat("id", "x", testInfo("x", 3), time.Now())
	if fi, _, ok := b.GetStat("id", "x"); !ok || fi.Size() != 3 {
		t.Errorf("second instance did not see the entry: %v, %v", fi, ok)
	}
	b.Invalidate("id", "x")
	if _, _, ok := a.GetStat("id", "x"); ok {
		t.Error("first instance served a removed entry")
	}
}

// sealPayload wraps a payload in the file header with a correct checksum.
func sealPayload(p []byte) []byte {
	sum := sha256.Sum256(p)
	out := append([]byte(diskMagic), diskVersion)
	out = append(out, sum[:]...)
	return append(out, p...)
}

// rawRecord encodes a record field by field, without the checks of the
// encoder, so a test can build invalid ones.
func rawRecord(name string, size int64, mode uint64, sec int64, nsec uint64, kind string) []byte {
	var p []byte
	p = binary.AppendUvarint(p, uint64(len(name)))
	p = append(p, name...)
	p = binary.AppendVarint(p, size)
	p = binary.AppendUvarint(p, mode)
	p = binary.AppendVarint(p, sec)
	p = binary.AppendUvarint(p, nsec)
	p = binary.AppendUvarint(p, uint64(len(kind)))
	return append(p, kind...)
}

func rawPayload(kind byte, body []byte) []byte {
	p := make([]byte, sha256.Size, 64+len(body))
	p = append(p, kind)
	p = binary.AppendVarint(p, 1)
	return append(p, body...)
}

func TestDecodeDiskEntryRejectsInvalidFields(t *testing.T) {
	t.Parallel()
	dirBody := func(n uint64, recs ...[]byte) []byte {
		b := binary.AppendUvarint(nil, n)
		for _, r := range recs {
			b = append(b, r...)
		}
		return b
	}
	tests := []struct {
		name    string
		payload []byte
		wantOK  bool
	}{
		{"valid stat", rawPayload(diskKindStat, rawRecord("a", 1, 0o644, 5, 6, "smb")), true},
		{"valid root stat", rawPayload(diskKindStat, rawRecord(".", 0, uint64(ModeDir|0o755), 0, 0, "")), true},
		{"valid dir", rawPayload(diskKindDir, dirBody(1, rawRecord("a", 1, 0o644, 5, 6, ""))), true},
		{"empty dir", rawPayload(diskKindDir, dirBody(0)), true},
		{"negative size", rawPayload(diskKindStat, rawRecord("a", -1, 0, 0, 0, "")), false},
		{"mode over 32 bits", rawPayload(diskKindStat, rawRecord("a", 1, 1<<32, 0, 0, "")), false},
		{"nanoseconds out of range", rawPayload(diskKindStat, rawRecord("a", 1, 0, 0, 1e9, "")), false},
		{"empty name", rawPayload(diskKindStat, rawRecord("", 1, 0, 0, 0, "")), false},
		{"name with slash", rawPayload(diskKindStat, rawRecord("a/b", 1, 0, 0, 0, "")), false},
		{"name dot dot", rawPayload(diskKindStat, rawRecord("..", 1, 0, 0, 0, "")), false},
		{"name too long", rawPayload(diskKindStat, rawRecord(strings.Repeat("a", diskMaxName+1), 1, 0, 0, 0, "")), false},
		{"type too long", rawPayload(diskKindStat, rawRecord("a", 1, 0, 0, 0, strings.Repeat("a", diskMaxName+1))), false},
		{"dot entry in a listing", rawPayload(diskKindDir, dirBody(1, rawRecord(".", 1, 0, 0, 0, ""))), false},
		{"count larger than the data", rawPayload(diskKindDir, dirBody(1000, rawRecord("a", 1, 0, 0, 0, ""))), false},
		{"count over the limit", rawPayload(diskKindDir, dirBody(diskMaxEntries+1)), false},
		{"count of fewer records than present", rawPayload(diskKindDir, dirBody(1, rawRecord("a", 1, 0, 0, 0, ""), rawRecord("b", 1, 0, 0, 0, ""))), false},
		{"truncated record", rawPayload(diskKindStat, rawRecord("abc", 1, 0, 0, 0, "")[:3]), false},
		{"unterminated varint", rawPayload(diskKindStat, []byte{0x80, 0x80, 0x80}), false},
		{"no body", rawPayload(diskKindStat, nil), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := decodeDiskEntry(sealPayload(tt.payload))
			if (err == nil) != tt.wantOK {
				t.Errorf("err = %v, want ok = %v", err, tt.wantOK)
			}
			if err != nil && !errors.Is(err, errBadEntry) {
				t.Errorf("err %v does not wrap errBadEntry", err)
			}
		})
	}
}

func FuzzDecodeDiskEntry(f *testing.F) {
	at := time.Unix(1_700_000_000, 123).UTC()
	seed := func(e diskEntry) {
		f.Add(encodeDiskEntry(e))
	}
	key, _ := diskKey(diskKindStat, "id", "a")
	seed(diskEntry{key: key, kind: diskKindStat, at: at,
		info: cachedInfo{name: "a", size: 7, mode: 0o644, mod: at, kind: "smb"}})
	seed(diskEntry{key: key, kind: diskKindDir, at: at, dir: testDir("a", "b", "c")})
	seed(diskEntry{key: key, kind: diskKindDir, at: at})
	seed(diskEntry{key: key, kind: diskKindStat, at: time.Time{},
		info: cachedInfo{name: ".", mode: ModeDir | 0o755}})
	f.Add([]byte(diskMagic))
	f.Add([]byte{})
	// Payloads without a header: the test seals them, so the fuzzer can
	// reach the field parsers without computing a checksum.
	f.Add(rawPayload(diskKindStat, rawRecord("a", 1, 0o644, 5, 6, "x")))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Try the input as a whole file and as a payload under a valid header.
		for _, b := range [][]byte{data, sealPayload(data)} {
			e, err := decodeDiskEntry(b)
			if err != nil {
				if !errors.Is(err, errBadEntry) {
					t.Fatalf("error %v does not wrap errBadEntry", err)
				}
				continue
			}
			// An accepted entry must survive a round trip through the
			// encoder: encoding what was decoded and decoding that again
			// gives bytes that no longer change.
			enc := encodeDiskEntry(e)
			e2, err := decodeDiskEntry(enc)
			if err != nil {
				t.Fatalf("re-decode of an accepted entry failed: %v", err)
			}
			if enc2 := encodeDiskEntry(e2); !bytes.Equal(enc, enc2) {
				t.Fatalf("round trip changed the entry:\n%x\n%x", enc, enc2)
			}
			if e2.key != e.key || e2.kind != e.kind || !e2.at.Equal(e.at) {
				t.Fatalf("header fields changed: %+v vs %+v", e, e2)
			}
		}
	})
}
