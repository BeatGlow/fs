//go:build integration

package upnp

import (
	"bytes"
	"context"
	"errors"
	gofs "io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
)

// The tests run against the MiniDLNA container of test/integration/minidlna
// (make upnp-up, or make upnp-integration) and are skipped unless the URL is
// set:
//
//	UPNP_TEST_MINIDLNA_URL        description URL, http://127.0.0.1:20200/rootDesc.xml
//	UPNP_TEST_MINIDLNA_CONTAINER  container name (fs-minidlna); the rescan test
//	                              copies a file into it with docker exec
//
// test/integration/minidlna/gen-media.sh makes the library: album "Dupes" with
// two tracks titled "Intro", one titled "AC/DC Medley" and one "Unique".

const (
	// mp3TagSize and mp3FrameSize describe the files gen-media.sh writes.
	mp3TagSize   = 1024
	mp3FrameSize = 417

	// scanTimeout bounds the wait for MiniDLNA to scan the library, and for
	// it to notice a change.
	scanTimeout = 90 * time.Second
)

func minidlnaURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv("UPNP_TEST_MINIDLNA_URL")
	if u == "" {
		t.Skip("UPNP_TEST_MINIDLNA_URL is not set (see test/integration/minidlna)")
	}
	return u
}

// dialMiniDLNA dials the server and waits until its library has been scanned
// far enough to hold the Dupes album, and returns the album's path.
func dialMiniDLNA(t *testing.T, opts ...fs.OpenOption) (*FS, string) {
	t.Helper()
	ctx := t.Context()
	// A listing is kept only while SystemUpdateID stays the same.
	// MiniDLNA puts its container address in the media URLs, which the host
	// cannot reach (Docker Desktop) and which is another host to the host
	// policy. Send every connection to the published port instead.
	raw := minidlnaURL(t)
	pu, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	published := pu.Host
	var d net.Dialer
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, published)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	f, err := Dial(ctx, raw, append([]fs.OpenOption{WithListingTTL(time.Nanosecond), WithCrossHost(), WithTransport(tr)}, opts...)...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })

	deadline := time.Now().Add(scanTimeout)
	for {
		dir, ok := findDir(f, "Dupes", 4)
		if ok {
			return f, dir
		}
		if time.Now().After(deadline) {
			t.Fatalf("no directory named Dupes after %v: MiniDLNA has not scanned the library", scanTimeout)
		}
		time.Sleep(time.Second)
	}
}

// findDir looks breadth first, down to depth levels, for a directory called
// name and returns its path. MiniDLNA lists the same tracks under several
// containers (Album, Artist, All Music, Folders), so the first hit is as good
// as any.
func findDir(f *FS, name string, depth int) (string, bool) {
	level := []string{"."}
	for range depth {
		var next []string
		for _, dir := range level {
			ents, err := f.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if !e.IsDir() {
					continue
				}
				p := path.Join(dir, e.Name())
				if e.Name() == name {
					return p, true
				}
				next = append(next, p)
			}
		}
		level = next
	}
	return "", false
}

func entryNames(t *testing.T, f *FS, dir string) []string {
	t.Helper()
	ents, err := f.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name()
	}
	return names
}

// TestIntegrationMiniDLNADuplicateTitles checks that two tracks with the same
// title get distinct names, by the rule in names.go: the lower object ID keeps
// the plain name, the other gets " (2)" before the extension.
func TestIntegrationMiniDLNADuplicateTitles(t *testing.T) {
	f, dupes := dialMiniDLNA(t)
	names := entryNames(t, f, dupes)
	t.Logf("%s: %q", dupes, names)

	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("name %q listed twice", n)
		}
		seen[n] = true
	}
	// MiniDLNA may put the track number in front of a title in an album
	// listing; look for the titles anywhere in the name.
	count := func(title string) int {
		n := 0
		for _, name := range names {
			if strings.Contains(name, title) {
				n++
			}
		}
		return n
	}
	if got := count("Intro"); got != 2 {
		t.Errorf("%d names contain \"Intro\", want 2", got)
	}
	if got := count("Unique"); got != 1 {
		t.Errorf("%d names contain \"Unique\", want 1", got)
	}

	// The rule itself, in whichever MiniDLNA container lists bare titles
	// (All Music does): "Intro.mp3" and "Intro (2).mp3" side by side.
	hits := dirsNamed(f, 4, func(names []string) bool {
		return slices.Contains(names, "Intro.mp3") && slices.Contains(names, "Intro (2).mp3")
	})
	if len(hits) == 0 {
		t.Errorf("no container lists both Intro.mp3 and Intro (2).mp3; Dupes lists %q", names)
	} else {
		t.Logf("dedup rule seen in %q", hits)
	}
}

// dirsNamed returns the directories, down to depth levels, whose entry names
// satisfy match.
func dirsNamed(f *FS, depth int, match func([]string) bool) []string {
	var hits []string
	level := []string{"."}
	for range depth {
		var next []string
		for _, dir := range level {
			ents, err := f.ReadDir(dir)
			if err != nil {
				continue
			}
			names := make([]string, len(ents))
			for i, e := range ents {
				names[i] = e.Name()
				if e.IsDir() {
					next = append(next, path.Join(dir, e.Name()))
				}
			}
			if match(names) {
				hits = append(hits, dir)
			}
		}
		level = next
	}
	return hits
}

// TestIntegrationMiniDLNASlashInTitle checks that the "/" in "AC/DC Medley"
// becomes U+2215 (names.go cleanTitle), so the entry is one file name, and
// that it reads.
func TestIntegrationMiniDLNASlashInTitle(t *testing.T) {
	f, dupes := dialMiniDLNA(t)
	var name string
	for _, n := range entryNames(t, f, dupes) {
		if strings.Contains(n, "Medley") {
			name = n
		}
	}
	if name == "" {
		t.Fatalf("no Medley entry in %q", entryNames(t, f, dupes))
	}
	if strings.Contains(name, "/") {
		t.Errorf("name %q contains a slash", name)
	}
	if !strings.Contains(name, "AC∕DC Medley") {
		t.Errorf("name %q does not hold \"AC\\u2215DC Medley\"", name)
	}
	if !gofs.ValidPath(path.Join(dupes, name)) {
		t.Errorf("%q is not a valid path", path.Join(dupes, name))
	}
	fi, err := f.Stat(path.Join(dupes, name))
	if err != nil {
		t.Fatalf("Stat(%q): %v", name, err)
	}
	it, ok := ItemOf(fi)
	if !ok || it.Title != "AC/DC Medley" {
		t.Errorf("Item = %+v, want the original title AC/DC Medley", it)
	}
}

// TestIntegrationMiniDLNAReadFile reads one track and checks its size against
// the listing, the ID3 header and the layout gen-media.sh writes.
func TestIntegrationMiniDLNAReadFile(t *testing.T) {
	f, dupes := dialMiniDLNA(t)
	var name string
	for _, n := range entryNames(t, f, dupes) {
		if strings.Contains(n, "Unique") {
			name = n
		}
	}
	if name == "" {
		t.Fatal("no Unique entry")
	}
	p := path.Join(dupes, name)
	fi, err := f.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", p, err)
	}
	if int64(len(b)) != fi.Size() {
		t.Errorf("read %d bytes, Stat says %d", len(b), fi.Size())
	}
	if !bytes.HasPrefix(b, []byte("ID3")) {
		t.Errorf("content starts with %q, want an ID3 tag", b[:min(len(b), 3)])
	}
	if rest := len(b) - mp3TagSize; rest <= 0 || rest%mp3FrameSize != 0 {
		t.Errorf("size %d is not a %d byte tag and whole %d byte frames", len(b), mp3TagSize, mp3FrameSize)
	}

	// A ranged read through the file agrees with the whole read.
	fl, err := f.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	ra, ok := fl.(interface {
		ReadAt([]byte, int64) (int, error)
	})
	if !ok {
		t.Fatal("File has no ReadAt")
	}
	buf := make([]byte, 100)
	if _, err := ra.ReadAt(buf, int64(mp3TagSize)); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if !bytes.Equal(buf, b[mp3TagSize:mp3TagSize+100]) {
		t.Error("ReadAt differs from ReadFile")
	}
}

// TestIntegrationMiniDLNATestFS runs fstest.TestFS over the album.
func TestIntegrationMiniDLNATestFS(t *testing.T) {
	f, dupes := dialMiniDLNA(t)
	sub, err := f.Sub(dupes)
	if err != nil {
		t.Fatal(err)
	}
	names := entryNames(t, f, dupes)
	if err := fstest.TestFS(sub, names...); err != nil {
		t.Fatal(err)
	}
}

// dockerExec runs a command in the container.
func dockerExec(ctx context.Context, container string, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", container}, args...)...) //nolint:gosec // test helper; the arguments come from the test itself
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New("docker exec " + strings.Join(args, " ") + ": " + err.Error() + ": " + strings.TrimSpace(string(out)))
	}
	return nil
}

// TestIntegrationMiniDLNARescan copies a new track into the media directory
// and waits for SystemUpdateID to change and for the track to be listed, the
// listing cache having been filled before. MiniDLNA notices the file through
// inotify; if it has not after a while the test sends it SIGHUP, which makes it
// rescan.
func TestIntegrationMiniDLNARescan(t *testing.T) {
	container := os.Getenv("UPNP_TEST_MINIDLNA_CONTAINER")
	if container == "" {
		t.Skip("UPNP_TEST_MINIDLNA_CONTAINER is not set (see test/integration/minidlna)")
	}
	// Not parallel: the tests of this file read the album the test changes.
	f, dupes := dialMiniDLNA(t)
	ctx := t.Context()
	const (
		live   = "/media/Music/Dupes/fresh_track.mp3"
		staged = "/opt/extra/fresh_track.mp3"
	)
	hasFresh := func() bool {
		ents, err := f.ReadDir(dupes)
		if err != nil {
			return false
		}
		for _, e := range ents {
			if strings.Contains(e.Name(), "Fresh Track") {
				return true
			}
		}
		return false
	}
	// Start clean: a previous run may have left the file behind.
	_ = dockerExec(ctx, container, "rm", "-f", live)
	waitFor(t, "a previous Fresh Track to disappear", func() bool { return !hasFresh() })

	before, err := f.SystemUpdateID(ctx)
	if err != nil {
		t.Fatalf("SystemUpdateID: %v", err)
	}
	t.Cleanup(func() {
		// Leave the library as the other tests expect it, and wait until
		// MiniDLNA has seen that too.
		_ = dockerExec(context.WithoutCancel(ctx), container, "rm", "-f", live)
		deadline := time.Now().Add(scanTimeout)
		for hasFresh() && time.Now().Before(deadline) {
			time.Sleep(time.Second)
		}
	})

	// Copy under another name and rename, so MiniDLNA never sees a half
	// written file.
	if err := dockerExec(ctx, container, "sh", "-c", "cp "+staged+" /media/Music/Dupes/.fresh.tmp && mv /media/Music/Dupes/.fresh.tmp "+live); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	hupped := false
	waitFor(t, "SystemUpdateID to change and Fresh Track to be listed", func() bool {
		if !hupped && time.Since(start) > 20*time.Second {
			hupped = true
			t.Log("no change after 20s; sending SIGHUP to minidlnad")
			_ = dockerExec(ctx, container, "sh", "-c", "kill -HUP $(cat /tmp/minidlna.pid)")
		}
		after, err := f.SystemUpdateID(ctx)
		if err != nil || after == before {
			return false
		}
		return hasFresh()
	})
	after, err := f.SystemUpdateID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Errorf("SystemUpdateID is still %d", after)
	}
	t.Logf("SystemUpdateID %d -> %d after %v", before, after, time.Since(start).Round(time.Second))
}

// waitFor polls cond every second until it holds or scanTimeout passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(scanTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", scanTimeout, what)
		}
		time.Sleep(time.Second)
	}
}
