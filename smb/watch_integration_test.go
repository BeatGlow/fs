//go:build integration

package smb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
)

// TestIntegrationWatch watches a directory of the Samba container and
// changes it from inside the container, as another client or a local user
// would. Each change must arrive as one event, in order. It runs only when
// SMB_TEST_CONTAINER names the container.
func TestIntegrationWatch(t *testing.T) {
	addr := testAddr(t)
	name := os.Getenv("SMB_TEST_CONTAINER")
	if name == "" {
		t.Skip("SMB_TEST_CONTAINER is not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	sh := func(script string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", "exec", name, "sh", "-c", script).CombinedOutput() //nolint:gosec // the container name comes from the test runner
		if err != nil {
			t.Fatalf("docker exec %q: %v: %s", script, err, out)
		}
	}
	dir := fmt.Sprintf("watch-%d", time.Now().UnixNano())
	sh("mkdir /srv/smb/private/" + dir)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", name, "rm", "-rf", "/srv/smb/private/"+dir).Run() //nolint:gosec // as above
	})

	creds := fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: "alice"}))
	f, err := Dial(ctx, "smb://alice@"+addr+"/private", creds, WithDialects("all"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	events := make(chan fs.Change, 16)
	errc := make(chan error, 1)
	wctx, stop := context.WithCancel(ctx)
	go func() {
		defer close(events)
		for c, err := range fs.Watch(wctx, f, dir) {
			if err != nil {
				errc <- err
				return
			}
			events <- c
		}
	}()

	next := func() fs.Change {
		t.Helper()
		select {
		case c, ok := <-events:
			if !ok {
				t.Fatalf("watch ended: %v", <-errc)
			}
			return c
		case <-time.After(15 * time.Second):
			t.Fatal("no event within 15s")
		}
		return fs.Change{}
	}
	// The notify request must be pending before the first change, or the
	// server has nothing to report it to. Give it a moment to arm.
	time.Sleep(500 * time.Millisecond)

	steps := []struct {
		script string
		want   fs.Change
	}{
		{"printf x > /srv/smb/private/" + dir + "/a.flac", fs.Change{Kind: fs.ChangeCreated, Path: dir + "/a.flac"}},
		{"mv /srv/smb/private/" + dir + "/a.flac /srv/smb/private/" + dir + "/b.flac", fs.Change{Kind: fs.ChangeRenamed, Path: dir + "/b.flac", OldPath: dir + "/a.flac"}},
		{"rm /srv/smb/private/" + dir + "/b.flac", fs.Change{Kind: fs.ChangeRemoved, Path: dir + "/b.flac"}},
	}
	for _, s := range steps {
		sh(s.script)
		got := next()
		t.Logf("%q: %+v", s.script, got)
		if got != s.want {
			t.Errorf("after %q: got %+v, want %+v", s.script, got, s.want)
		}
	}
	stop()
	for c := range events { // drain until the watch ends
		t.Logf("event after stop: %+v", c)
	}
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Errorf("watch ended with %v, want context.Canceled", err)
	}
}
