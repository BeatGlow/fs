//go:build integration

package nfs_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs"
)

const bigSize = 5 << 20

func server(t *testing.T) (addr, export string) {
	t.Helper()
	addr, export = os.Getenv("NFS_TEST_ADDR"), os.Getenv("NFS_TEST_EXPORT")
	if addr == "" || export == "" {
		t.Skip("NFS_TEST_ADDR and NFS_TEST_EXPORT are not set")
	}
	return addr, export
}

// serverURL is the nfs:// URL of export on addr.
func serverURL(addr, export string) string {
	return (&url.URL{Scheme: "nfs", Host: addr, Path: export}).String()
}

// versions are the minor versions every test runs against.
var versions = []string{"4.2", "4.1", "4.0", "3"}

// mountPort returns NFS_TEST_MOUNTPORT, the host port that reaches the MOUNT
// service of the test server. NFSv3 needs it, because the portmapper inside
// the container answers with container ports. Without it the test is skipped.
func mountPort(t *testing.T) int {
	t.Helper()
	s := os.Getenv("NFS_TEST_MOUNTPORT")
	if s == "" {
		t.Skip("NFS_TEST_MOUNTPORT is not set")
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("NFS_TEST_MOUNTPORT = %q: %v", s, err)
	}
	return n
}

// versionOptions selects exactly version v. For NFSv3 it adds the MOUNT port.
func versionOptions(t *testing.T, v string) []fs.OpenOption {
	t.Helper()
	opts := []fs.OpenOption{nfs.WithVersions(v)}
	if v == "3" {
		opts = append(opts, nfs.WithMountPort(mountPort(t)))
	}
	return opts
}

// versionQuery is the URL query that selects exactly version v.
func versionQuery(t *testing.T, v string) string {
	t.Helper()
	q := "vers=" + v
	if v == "3" {
		q += "&mountport=" + strconv.Itoa(mountPort(t))
	}
	return q
}

// mount dials the test server with exactly version v.
func mount(t *testing.T, v string, opts ...fs.OpenOption) *nfs.FS {
	t.Helper()
	addr, export := server(t)
	fsys, err := nfs.Dial(t.Context(), serverURL(addr, export), append(opts, versionOptions(t, v)...)...)
	if err == nil && fsys.Version() != v {
		t.Fatalf("negotiated %s, want %s", fsys.Version(), v)
	}
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return fsys
}

func testReadFile(t *testing.T, v string) {
	fsys := mount(t, v)
	tests := []struct{ name, want string }{
		{"hello.txt", "hello, world\n"},
		{"dir/a.txt", "a\n"},
		{"dir/b.txt", "b\n"},
		{"dir/sub/deep.txt", "deep\n"},
		{"ünïcödé.txt", "unicode\n"},
		{"link", "hello, world\n"},
	}
	for _, tt := range tests {
		got, err := fsys.ReadFile(tt.name)
		if err != nil || string(got) != tt.want {
			t.Errorf("ReadFile(%q) = %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}
}

func testStat(t *testing.T, v string) {
	fsys := mount(t, v)
	tests := []struct {
		name  string
		size  int64
		isDir bool
	}{
		{"hello.txt", 13, false},
		{"big.bin", bigSize, false},
		{"dir", -1, true},
		{"empty", -1, true},
		{".", -1, true},
		{"link", 13, false},
		{"ünïcödé.txt", 8, false},
	}
	for _, tt := range tests {
		fi, err := fsys.Stat(tt.name)
		if err != nil {
			t.Errorf("Stat(%q): %v", tt.name, err)
			continue
		}
		if fi.IsDir() != tt.isDir || tt.size >= 0 && fi.Size() != tt.size {
			t.Errorf("Stat(%q) = %v", tt.name, fi)
		}
		if _, ok := fi.Sys().(*nfs.Attr); !ok {
			t.Errorf("Stat(%q).Sys() = %T", tt.name, fi.Sys())
		}
	}
	if _, err := fsys.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Stat(nope) error = %v", err)
	}
	ti, err := fsys.StatTyped("hello.txt")
	if err != nil || ti.FSType() != "nfs" {
		t.Errorf("StatTyped = %v, %v", ti, err)
	}
}

func testReadDirPaging(t *testing.T, v string) {
	fsys := mount(t, v)
	ents, err := fsys.ReadDir("many")
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1500 {
		t.Fatalf("got %d entries, want 1500", len(ents))
	}
	for i, e := range ents {
		if want := fmt.Sprintf("f%04d", i); e.Name() != want || e.IsDir() {
			t.Fatalf("entry %d = %q, want %q", i, e.Name(), want)
		}
	}
	// Streaming in small chunks yields the same set.
	d, err := fsys.Open("many")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck // test
	seen := map[string]bool{}
	for {
		part, err := d.(gofs.ReadDirFile).ReadDir(100)
		for _, e := range part {
			seen[e.Name()] = true
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 1500 {
		t.Errorf("chunked listing saw %d names", len(seen))
	}
	root, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]gofs.FileMode{}
	for _, e := range root {
		names[e.Name()] = e.Type()
	}
	for _, want := range []string{"hello.txt", "dir", "empty", "big.bin", "link", "escape", "many", "ünïcödé.txt"} {
		if _, ok := names[want]; !ok {
			t.Errorf("root listing lacks %q", want)
		}
	}
	if names["link"] != gofs.ModeSymlink || names["dir"] != gofs.ModeDir {
		t.Errorf("types: link=%v dir=%v", names["link"], names["dir"])
	}
	if ents, err := fsys.ReadDir("empty"); err != nil || len(ents) != 0 {
		t.Errorf("ReadDir(empty) = %v, %v", ents, err)
	}
}

func testSymlinks(t *testing.T, v string) {
	fsys := mount(t, v)
	if got, err := fsys.ReadFile("link"); err != nil || string(got) != "hello, world\n" {
		t.Errorf("link = %q, %v", got, err)
	}
	got, err := fsys.ReadFile("escape")
	if err == nil {
		t.Fatalf("escape resolved to %d bytes: %q", len(got), got[:min(len(got), 40)])
	}
	if !errors.Is(err, gofs.ErrInvalid) && !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("escape error = %v, want ErrInvalid or ErrNotExist", err)
	}
	if strings.Contains(string(got), "root:") {
		t.Error("read the host's passwd file")
	}
}

func bigHash(t *testing.T, fsys *nfs.FS) string {
	t.Helper()
	b, err := fsys.ReadFile("big.bin.sha256")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		t.Fatal("empty big.bin.sha256")
	}
	return fields[0]
}

func testBigFileCopy(t *testing.T, v string) {
	fsys := mount(t, v)
	want := bigHash(t, fsys)
	f, err := fsys.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil || n != bigSize {
		t.Fatalf("Copy = %d, %v", n, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("sha256 = %s, want %s", got, want)
	}
	all, err := fsys.ReadFile("big.bin")
	if err != nil || len(all) != bigSize {
		t.Fatalf("ReadFile = %d bytes, %v", len(all), err)
	}
	sum := sha256.Sum256(all)
	if hex.EncodeToString(sum[:]) != want {
		t.Error("ReadFile hash mismatch")
	}
}

func testBigFileReadAt(t *testing.T, v string) {
	fsys := mount(t, v)
	f, err := fsys.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	ra := f.(io.ReaderAt)
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test offsets
	for range 50 {
		off := rng.Int64N(bigSize)
		size := 1 + rng.IntN(300<<10)
		p := make([]byte, size)
		n, err := ra.ReadAt(p, off)
		wantN := int(min(int64(size), bigSize-off))
		if n != wantN || (wantN < size) != errors.Is(err, io.EOF) || err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(%d, %d) = %d, %v; want %d", size, off, n, err, wantN)
		}
		if !bytes.Equal(p[:n], bytes.Repeat([]byte{'A'}, n)) {
			t.Fatalf("ReadAt(%d, %d) returned unexpected bytes", size, off)
		}
	}
	if _, err := f.(io.Seeker).Seek(-5, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f); err != nil || string(b) != "AAAAA" {
		t.Errorf("tail = %q, %v", b, err)
	}
}

// concurrentReaders is the number of simultaneous readers in testConcurrentReads.
const concurrentReaders = 200

func testConcurrentReads(t *testing.T, v string) {
	fsys := mount(t, v, nfs.WithLimits(16, 8))
	want := bigHash(t, fsys)
	var wg sync.WaitGroup
	errs := make(chan error, concurrentReaders)
	for i := range concurrentReaders {
		wg.Go(func() {
			switch i % 4 {
			case 0:
				b, err := fsys.ReadFile("hello.txt")
				if err != nil || string(b) != "hello, world\n" {
					errs <- fmt.Errorf("hello.txt: %q, %w", b, err)
				}
			case 1:
				b, err := fsys.ReadFile("big.bin")
				if err != nil {
					errs <- err
					return
				}
				sum := sha256.Sum256(b)
				if hex.EncodeToString(sum[:]) != want {
					errs <- errors.New("big.bin hash mismatch")
				}
			case 2:
				if ents, err := fsys.ReadDir("many"); err != nil || len(ents) != 1500 {
					errs <- fmt.Errorf("many: %d, %w", len(ents), err)
				}
			case 3:
				if b, err := fsys.ReadFile("dir/sub/deep.txt"); err != nil || string(b) != "deep\n" {
					errs <- fmt.Errorf("deep: %q, %w", b, err)
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func testFSTest(t *testing.T, v string) {
	fsys := mount(t, v)
	// The root holds symlinks (one dangling on purpose), which fstest cannot
	// verify because Open follows them while ReadDir does not. Check the
	// subtrees instead.
	dir, err := fsys.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(dir, "a.txt", "b.txt", "sub/deep.txt"); err != nil {
		t.Errorf("dir: %v", err)
	}
	if testing.Short() {
		return
	}
	many, err := fsys.Sub("many")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(many, "f0000", "f0750", "f1499"); err != nil {
		t.Errorf("many: %v", err)
	}
}

func testRegistry(t *testing.T, v string) {
	addr, export := server(t)
	for _, tt := range []struct{ name, url string }{
		{"whole export", fmt.Sprintf("nfs://%s%s?%s", addr, export, versionQuery(t, v))},
		{"explicit export and subdir", fmt.Sprintf("nfs://%s/dir?%s&export=%s", addr, versionQuery(t, v), export)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fsys, err := fs.Open(t.Context(), tt.url)
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.(io.Closer).Close() //nolint:errcheck // test
			if fsys.Type() != "nfs" {
				t.Errorf("Type = %q", fsys.Type())
			}
			name := "hello.txt"
			if strings.Contains(tt.name, "subdir") {
				name = "a.txt"
			}
			if b, err := gofs.ReadFile(fsys, name); err != nil || len(b) == 0 {
				t.Errorf("ReadFile(%s) = %q, %v", name, b, err)
			}
		})
	}
}

func testClose(t *testing.T, v string) {
	fsys := mount(t, v)
	f, err := fsys.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := fsys.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fsys.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := fsys.Stat("hello.txt"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v", err)
	}
	if _, err := f.Read(make([]byte, 1)); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Read after Close = %v", err)
	}
}

func testErrors(t *testing.T, v string) {
	fsys := mount(t, v)
	var pe *gofs.PathError
	var ne *nfs.Error
	_, err := fsys.Open("dir/missing")
	if !errors.As(err, &pe) || !errors.As(err, &ne) || ne.Op != "LOOKUP" || ne.Version != v || !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Open(missing) error = %v", err)
	}
	if _, err := fsys.Open("hello.txt/x"); err == nil {
		t.Error("opening below a file succeeded")
	}
	// A MOUNT server may answer ACCES for a path it doesn't export, so as not
	// to reveal which paths exist; Ganesha does. NFSv4 looks the path up in
	// the pseudo-filesystem and gets NOENT.
	_, err = nfs.Dial(t.Context(), serverURL(os.Getenv("NFS_TEST_ADDR"), "/no/such/export"), versionOptions(t, v)...)
	if !errors.Is(err, gofs.ErrNotExist) && (v != "3" || !errors.Is(err, gofs.ErrPermission)) {
		t.Errorf("Dial(bad export) error = %v", err)
	}
}

// TestIntegration runs the whole matrix once per minor version.
func TestIntegration(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T, v string)
	}{
		{"ReadFile", testReadFile},
		{"Stat", testStat},
		{"ReadDirPaging", testReadDirPaging},
		{"Symlinks", testSymlinks},
		{"BigFileCopy", testBigFileCopy},
		{"BigFileReadAt", testBigFileReadAt},
		{"ConcurrentReads", testConcurrentReads},
		{"FSTest", testFSTest},
		{"Registry", testRegistry},
		{"Close", testClose},
		{"Errors", testErrors},
		{"TailRead", testTailRead},
		{"IdentityInfo", testIdentityInfo},
		{"CancelMidRead", testCancelMidRead},
		{"SequentialReadWithReadAhead", testSequentialReadWithReadAhead},
		{"ThroughputSanity", testThroughputSanity},
	}
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) { tt.run(t, v) })
			}
		})
	}
}

// TestIntegrationV3Listing reads a directory of 1500 entries, far more than
// one READDIR page, in several chunk sizes and checks that nothing repeats
// or is lost across the page boundaries.
func TestIntegrationV3Listing(t *testing.T) {
	fsys := mount(t, "3")
	if fsys.Version() != "3" {
		t.Fatalf("Version = %q, want 3", fsys.Version())
	}
	for _, n := range []int{1, 7, 128, 1499, 1500, 1501} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			d, err := fsys.Open("many")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck // test
			seen := map[string]bool{}
			for {
				part, err := d.(gofs.ReadDirFile).ReadDir(n)
				for _, e := range part {
					if seen[e.Name()] {
						t.Fatalf("%q listed twice", e.Name())
					}
					seen[e.Name()] = true
				}
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(seen) != 1500 {
				t.Errorf("listed %d entries, want 1500", len(seen))
			}
		})
	}
	// NFSv3 has no change attribute; the version of a file comes from its ctime.
	fi, err := fsys.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if fs.Version(fi) == "" {
		t.Error("Version of hello.txt is empty, want one derived from the ctime")
	}
}

// TestIntegrationV3Root dials the server with NFSv3 and no export path. The
// root lists the server's exports, whether the server grants MNT of "/" (and
// shows its own pseudo file system) or the client builds one from the export
// list, and the export's files read through it.
func TestIntegrationV3Root(t *testing.T) {
	addr, export := server(t)
	top, _, _ := strings.Cut(strings.Trim(export, "/"), "/")
	for _, path := range []string{"", "/"} {
		t.Run("path "+path, func(t *testing.T) {
			fsys, err := nfs.Dial(t.Context(), serverURL(addr, path), versionOptions(t, "3")...)
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			ents, err := fsys.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, e := range ents {
				if e.Name() == top {
					found = true
					if !e.IsDir() {
						t.Errorf("%q is not a directory", top)
					}
				}
			}
			if !found {
				t.Fatalf("root lists %d entries, none is %q", len(ents), top)
			}
			name := strings.Trim(export, "/") + "/hello.txt"
			if got, err := fsys.ReadFile(name); err != nil || string(got) != "hello, world\n" {
				t.Errorf("ReadFile(%q) = %q, %v", name, got, err)
			}
		})
	}
}

func TestIntegrationVersion(t *testing.T) {
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			fsys := mount(t, v)
			if fsys.Version() != v || fsys.Type() != "nfs" {
				t.Errorf("Version = %q, Type = %q", fsys.Version(), fsys.Type())
			}
		})
	}
}

// TestIntegrationDefaultVersions checks that the default order negotiates
// the newest version the server offers.
func TestIntegrationDefaultVersions(t *testing.T) {
	addr, export := server(t)
	fsys, err := nfs.Dial(t.Context(), serverURL(addr, export))
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close() //nolint:errcheck // test
	if fsys.Version() != "4.2" {
		t.Errorf("default Versions negotiated %q, want 4.2", fsys.Version())
	}
	if b, err := fsys.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
		t.Errorf("ReadFile = %q, %v", b, err)
	}
}

func testTailRead(t *testing.T, v string) {
	fsys := mount(t, v)
	f, err := fsys.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	p := make([]byte, 128)
	n, err := f.(io.ReaderAt).ReadAt(p, bigSize-128)
	if err != nil || n != 128 || !bytes.Equal(p, bytes.Repeat([]byte{'A'}, 128)) {
		t.Fatalf("ReadAt tail = %d bytes, %v", n, err)
	}
	if pr, ok := f.(interface{ PreferredReadSize() int }); !ok || pr.PreferredReadSize() < 4096 {
		t.Errorf("PreferredReadSize missing or tiny: %v", ok)
	}
}

func testIdentityInfo(t *testing.T, v string) {
	fsys := mount(t, v)
	fi, err := fsys.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := fs.FileID(fi)
	if !ok || strings.Contains(id, ":") || fs.Version(fi) == "" {
		t.Errorf("FileID = %q, %v; Version = %q", id, ok, fs.Version(fi))
	}
	ents, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "hello.txt" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := fs.FileID(info); got != id || fs.Version(info) != fs.Version(fi) {
			t.Errorf("DirEntry.Info identity %q/%q differs from Stat %q/%q", got, fs.Version(info), id, fs.Version(fi))
		}
	}
}

func testCancelMidRead(t *testing.T, v string) {
	fsys := mount(t, v)
	f, err := fsys.OpenContext(t.Context(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.ReadContext(ctx, make([]byte, 1<<20)); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadContext with a cancelled context: error = %v", err)
	}
	if _, err := fsys.ReadFileContext(ctx, "big.bin"); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadFileContext with a cancelled context: error = %v", err)
	}
	// A context that expires during a long read interrupts it.
	short, stop := context.WithTimeout(t.Context(), time.Microsecond)
	defer stop()
	time.Sleep(time.Millisecond)
	if _, err := fsys.ReadFileContext(short, "big.bin"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expired context: error = %v", err)
	}
	if b, err := fsys.ReadFile("hello.txt"); err != nil || len(b) == 0 {
		t.Errorf("mount unusable after cancellations: %v", err)
	}
}

func testSequentialReadWithReadAhead(t *testing.T, v string) {
	fsys := mount(t, v, nfs.WithReadAhead(4), nfs.WithSizes(64<<10, 0))
	want := bigHash(t, fsys)
	f, err := fsys.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	h := sha256.New()
	buf := make([]byte, 100<<10) // not a multiple of the read size
	for {
		n, err := f.Read(buf)
		h.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("sha256 = %s, want %s", got, want)
	}
}

func testThroughputSanity(t *testing.T, v string) {
	fsys := mount(t, v, nfs.WithSizes(64<<10, 0), nfs.WithLimits(0, 8))
	f, err := fsys.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	p := make([]byte, bigSize)
	start := time.Now()
	n, err := f.(io.ReaderAt).ReadAt(p, 0)
	el := time.Since(start)
	if n != bigSize || (err != nil && !errors.Is(err, io.EOF)) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	rate := float64(n) / (1 << 20) / el.Seconds()
	t.Logf("pipelined ReadAt of %d MiB: %v (%.0f MiB/s)", n>>20, el, rate)
	// A deliberately low floor: it catches serial 1-byte-at-a-time
	// behaviour, not a slow machine.
	if rate < 5 {
		t.Errorf("throughput %.1f MiB/s is below the sanity floor of 5 MiB/s", rate)
	}
}

// TestIntegrationLeaseRenewal idles for longer than Ganesha's default
// 60 second lease. Without renewal the server drops the client, and the
// client logs that it had to build a new session. With renewal it logs
// nothing and the mount just works.
func TestIntegrationLeaseRenewal(t *testing.T) {
	if testing.Short() {
		t.Skip("idles for more than a lease period")
	}
	addr, export := server(t)
	for _, v := range []string{"4.2", "4.1"} {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			var logs syncWriter
			fsys, err := nfs.Dial(t.Context(), serverURL(addr, export), nfs.WithVersions(v),
				fs.WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))))
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			if _, err := fsys.ReadFile("hello.txt"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(75 * time.Second)
			b, err := fsys.ReadFile("hello.txt")
			if err != nil || string(b) != "hello, world\n" {
				t.Fatalf("ReadFile after idling = %q, %v", b, err)
			}
			if s := logs.String(); strings.Contains(s, "session lost") || strings.Contains(s, "client ID") {
				t.Errorf("the session was lost while idle, so the lease was not renewed:\n%s", s)
			}
		})
	}
}

type syncWriter struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// TestIntegrationServerRestart restarts the Ganesha container in the middle
// of a read and checks that the read goes on and the data is intact. It
// needs docker and a container named fs-ganesha, so it only runs when
// NFS_TEST_RESTART=1. The restart takes about a grace period (90s).
func TestIntegrationServerRestart(t *testing.T) {
	if os.Getenv("NFS_TEST_RESTART") != "1" {
		t.Skip("set NFS_TEST_RESTART=1 to restart the Ganesha container")
	}
	addr, export := server(t)
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			var logs syncWriter
			fsys, err := nfs.Dial(t.Context(), serverURL(addr, export), nfs.WithVersions(v),
				nfs.WithTimeouts(0, 0, 4*time.Minute),
				fs.WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))))
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			want := bigHash(t, fsys)
			f, err := fsys.Open("big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close() //nolint:errcheck // test
			h := sha256.New()
			if _, err := io.CopyN(h, f, 2<<20); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("docker", "restart", "fs-ganesha").CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
				t.Fatalf("docker restart: %v: %s", err, out)
			}
			if _, err := io.Copy(h, f); err != nil {
				t.Fatalf("read after the restart: %v\nlogs:\n%s", err, logs.String())
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				t.Errorf("sha256 = %s, want %s", got, want)
			}
			t.Logf("client log during the restart:\n%s", logs.String())
			if b, err := fsys.ReadFile("hello.txt"); err != nil || string(b) != "hello, world\n" {
				t.Errorf("ReadFile after the restart = %q, %v", b, err)
			}
		})
	}
}
