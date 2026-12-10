package sftp

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// deepTree has a six-level path, links in the middle of paths, and a link
// that leaves the view rooted at /v.
func deepTree() fstest.MapFS {
	return fstest.MapFS{
		"v/a/b/c/d/e/f.txt":  {Data: []byte("deep"), Mode: 0o644},
		"v/real/sub/f.txt":   {Data: []byte("through the link"), Mode: 0o644},
		"v/a/link":           {Data: []byte("../real"), Mode: fs.ModeSymlink | 0o777},
		"v/a/out":            {Data: []byte("/outside"), Mode: fs.ModeSymlink | 0o777},
		"v/a/plain.txt":      {Data: []byte("x"), Mode: 0o644},
		"outside/sub/f.txt":  {Data: []byte("secret"), Mode: 0o644},
		"outside/sub/g.txt":  {Data: []byte("secret"), Mode: 0o644},
		"v/a/b/c/d/e/g.flac": {Data: []byte("g"), Mode: 0o644},
	}
}

// TestResolveSendsLStatsTogether checks that the LSTATs for the components
// of a path go out together: with every LSTAT taking a second, a path six
// levels deep resolves in one second, not six.
func TestResolveSendsLStatsTogether(t *testing.T) {
	srv := start(t, deepTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f, err := Dial(context.Background(), urlFor(srv, "/v"), WithInsecureHostKey(), WithAgent(AgentOff), pipeDialer(srv))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close() //nolint:errcheck // test
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Delay: time.Second})
		before := srv.Stats().Requests[wire.TypeLStat]
		begin := time.Now()
		fi, err := f.Stat("a/b/c/d/e/f.txt")
		if err != nil || fi.Size() != 4 {
			t.Fatalf("Stat = %v, %v", fi, err)
		}
		if d := time.Since(begin); d != time.Second {
			t.Errorf("Stat took %v of fake time, want 1s: the LSTATs were not sent together", d)
		}
		if got := srv.Stats().Requests[wire.TypeLStat] - before; got != 6 {
			t.Errorf("%d LSTATs, want one per component (6)", got)
		}
	})
}

// TestResolveIgnoresAnswersThroughLinks checks that answers for paths that
// the server resolved through a symbolic link are never used: the walk
// follows the link itself and asks again.
func TestResolveIgnoresAnswersThroughLinks(t *testing.T) {
	t.Parallel()
	srv := start(t, deepTree(), nil)
	// Poison every answer for a path through the links. Using any of them
	// would fail the reads below or, for "out", make the escape look fine.
	for _, p := range []string{"/v/a/link/sub", "/v/a/link/sub/f.txt"} {
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: p, HasStatus: true, Status: wire.StatusPermissionDenied})
	}
	f := dialTo(t, srv, "/v")
	tests := []struct {
		name string
		want string
		err  error
	}{
		{name: "a/link/sub/f.txt", want: "through the link"},
		{name: "a/out/sub/f.txt", err: fs.ErrInvalid},  // the link leaves the root
		{name: "a/plain.txt/x/y", err: fs.ErrNotExist}, // a file in the middle
		{name: "a/b/nope/d/e", err: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := f.ReadFile(tt.name)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("ReadFile = %q, %v; want %v", got, err, tt.err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Fatalf("ReadFile = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	t.Run("listing through a link", func(t *testing.T) {
		t.Parallel()
		ents, err := f.ReadDir("a/link/sub")
		if err != nil || len(ents) != 1 || ents[0].Name() != "f.txt" {
			t.Fatalf("ReadDir = %v, %v", ents, err)
		}
	})
	t.Run("escape message", func(t *testing.T) {
		t.Parallel()
		if _, err := f.Stat("a/out/sub/g.txt"); err == nil || !strings.Contains(err.Error(), "leaves the root") {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestResolveCancelsAfterLink checks that a walk does not wait for answers
// it will throw away: an LSTAT through a link that never answers does not
// hold up the walk, which follows the link instead.
func TestResolveCancelsAfterLink(t *testing.T) {
	srv := start(t, deepTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f, err := Dial(context.Background(), urlFor(srv, "/v"), WithInsecureHostKey(), WithAgent(AgentOff), pipeDialer(srv),
			WithTimeouts(0, time.Minute, 0, -1))
		if err != nil {
			t.Fatal(err)
		}
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/v/a/link/sub/f.txt", Hang: true})
		begin := time.Now()
		got, err := f.ReadFile("a/link/sub/f.txt")
		if err != nil || string(got) != "through the link" {
			t.Fatalf("ReadFile = %q, %v", got, err)
		}
		if d := time.Since(begin); d != 0 {
			t.Errorf("ReadFile took %v of fake time: it waited for an answer through the link", d)
		}
		_ = f.Close()
	})
}

func TestPlainRun(t *testing.T) {
	t.Parallel()
	long := strings.Split(strings.Repeat("x/", lstatFanout+5)+"y", "/")
	tests := []struct {
		in   []string
		want int
	}{
		{[]string{"a", "b", "c"}, 3},
		{[]string{"a", "..", "c"}, 1},
		{[]string{"a", ".", "c"}, 1},
		{[]string{"a", "", "c"}, 1},
		{[]string{".."}, 0},
		{long, lstatFanout},
	}
	for _, tt := range tests {
		if got := len(plainRun(tt.in)); got != tt.want {
			t.Errorf("plainRun(%q) has %d components, want %d", tt.in, got, tt.want)
		}
	}
}
