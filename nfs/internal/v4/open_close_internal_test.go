package v4

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/beatglow/fs/nfs/internal/nfs4"
	"github.com/beatglow/fs/nfs/internal/nfstest"
	"github.com/beatglow/fs/nfs/internal/proto"
)

// TestOpenAfterCloseSnapshotClosesTheFile covers L4: an Open that finishes
// after Close has taken its list of open files must not leave the file open
// on the server. It gets fs.ErrClosed, and the open is closed.
func TestOpenAfterCloseSnapshotClosesTheFile(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.0", "4.1", "4.2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, fstest.MapFS{"hello.txt": {Data: []byte("hello")}}, nil)
			cfg := proto.Config{
				Addr: "fake:2049", Export: "/export", UID: 1000, GID: 1000,
				CallTimeout: 5 * time.Second, RetryTimeout: 5 * time.Second,
				Dialer: func(context.Context, string, string) (net.Conn, error) { return srv.Dial() },
			}
			b, err := Dial(t.Context(), cfg, version)
			if err != nil {
				t.Fatal(err)
			}
			c := b.(*Client)
			t.Cleanup(func() { _ = c.Close(context.Background()) })
			root, _ := c.Root(t.Context())
			ents, err := c.LookupPath(t.Context(), root.Handle, strings.Split("hello.txt", "/"))
			if err != nil {
				t.Fatal(err)
			}

			c.closeFiles(t.Context()) // Close's snapshot; the client is not marked closed yet
			_, err = c.Open(t.Context(), ents[0].Handle)
			if !errors.Is(err, fs.ErrClosed) {
				t.Fatalf("Open after the snapshot: error = %v, want fs.ErrClosed", err)
			}
			if got := srv.Stats().OpenStates; got != 0 {
				t.Errorf("server holds %d open states, want 0: the file must be closed", got)
			}
			if got := srv.Stats().Ops[nfs4.OP_CLOSE]; got != 1 {
				t.Errorf("server saw %d CLOSE operations, want 1", got)
			}
		})
	}
}
