package v4_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	v4 "github.com/BeatGlow/fs/nfs/internal/v4"
)

var allVersions = []string{"4.0", "4.1", "4.2"}

func forVersions(t *testing.T, fn func(t *testing.T, version string)) {
	t.Helper()
	for _, v := range allVersions {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			fn(t, v)
		})
	}
}

// openByLookup finds name below the root, which on 4.0 records the
// directory and name that OPEN needs.
func openByLookup(t *testing.T, c *v4.Client, name string) (proto.OpenFile, proto.Handle) {
	t.Helper()
	root, _ := c.Root(t.Context())
	ents, err := c.LookupPath(t.Context(), root.Handle, strings.Split(name, "/"))
	if err != nil {
		t.Fatalf("LookupPath(%q): %v", name, err)
	}
	h := ents[len(ents)-1].Handle
	of, err := c.Open(t.Context(), h)
	if err != nil {
		t.Fatalf("Open(%q): %v", name, err)
	}
	return of, h
}

func readAll(t *testing.T, of proto.OpenFile, size int) []byte {
	t.Helper()
	p := make([]byte, size)
	n, _, err := of.ReadAt(t.Context(), p, 0)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	return p[:n]
}

func TestOpenReadClose(t *testing.T) {
	t.Parallel()
	forVersions(t, func(t *testing.T, version string) {
		srv := nfstest.NewServer(t, testFS(), &nfstest.Options{MaxRead: 4})
		c := mustDial(t, srv, version, nil)
		of, _ := openByLookup(t, c, "hello.txt")
		if got := srv.Stats().OpenStates; got != 1 {
			t.Fatalf("server holds %d open states, want 1", got)
		}
		if got := string(readAll(t, of, 100)); got != "hello, world\n" {
			t.Errorf("read %q", got)
		}
		if err := of.Close(t.Context()); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := of.Close(t.Context()); err != nil {
			t.Errorf("second Close: %v", err)
		}
		if got := srv.Stats().OpenStates; got != 0 {
			t.Errorf("server holds %d open states after Close, want 0", got)
		}
		if _, _, err := of.ReadAt(t.Context(), make([]byte, 4), 0); !errors.Is(err, fs.ErrClosed) {
			t.Errorf("ReadAt after Close: error = %v, want ErrClosed", err)
		}
		if _, _, err := of.ReadAt(t.Context(), make([]byte, 4), -1); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("ReadAt at -1: error = %v, want ErrInvalid", err)
		}
	})
}

func TestOpenStateOps(t *testing.T) {
	t.Parallel()
	forVersions(t, func(t *testing.T, version string) {
		srv := nfstest.NewServer(t, testFS(), nil)
		c := mustDial(t, srv, version, nil)
		of, _ := openByLookup(t, c, "dir/a")
		_ = of.Close(t.Context())
		ops := srv.Stats().Ops
		if ops[nfs4.OP_OPEN] != 1 || ops[nfs4.OP_CLOSE] != 1 {
			t.Errorf("OPEN x%d, CLOSE x%d, want one each", ops[nfs4.OP_OPEN], ops[nfs4.OP_CLOSE])
		}
		wantConfirm, wantSetClient := 0, 0
		if version == "4.0" {
			wantConfirm, wantSetClient = 1, 1
		}
		if ops[nfs4.OP_OPEN_CONFIRM] != wantConfirm || ops[nfs4.OP_SETCLIENTID] != wantSetClient || ops[nfs4.OP_SETCLIENTID_CONFIRM] != wantSetClient {
			t.Errorf("OPEN_CONFIRM x%d, SETCLIENTID x%d, SETCLIENTID_CONFIRM x%d", ops[nfs4.OP_OPEN_CONFIRM], ops[nfs4.OP_SETCLIENTID], ops[nfs4.OP_SETCLIENTID_CONFIRM])
		}
	})
}

func TestOpenMissingFile(t *testing.T) {
	t.Parallel()
	forVersions(t, func(t *testing.T, version string) {
		tree := testFS()
		srv := nfstest.NewServer(t, tree, nil)
		c := mustDial(t, srv, version, nil)
		root, _ := c.Root(t.Context())
		ents, _ := c.LookupPath(t.Context(), root.Handle, []string{"dir", "a"})
		srv.Update(func() { delete(tree, "dir/a") })
		_, err := c.Open(t.Context(), ents[1].Handle)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Open of a removed file: error = %v, want ErrNotExist", err)
		}
	})
}

func TestOpenManyFilesAndCloseAll(t *testing.T) {
	t.Parallel()
	forVersions(t, func(t *testing.T, version string) {
		srv := nfstest.NewServer(t, testFS(), nil)
		c, err := v4.Dial(t.Context(), cfgFor(srv.Dial), version)
		if err != nil {
			t.Fatal(err)
		}
		b := c.(*v4.Client)
		for _, name := range []string{"hello.txt", "sparse.bin", "dir/a"} {
			openByLookup(t, b, name)
		}
		if got := srv.Stats().OpenStates; got != 3 {
			t.Fatalf("open states = %d, want 3", got)
		}
		if err := b.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := srv.Stats().OpenStates; got != 0 {
			t.Errorf("Close left %d open states on the server", got)
		}
	})
}

func TestOpenWithoutNameFallsBackOn40(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), nil)
	c := mustDial(t, srv, "4.0", nil)
	root, _ := c.Root(t.Context())
	ents, _ := c.LookupPath(t.Context(), root.Handle, []string{"hello.txt"})
	// A second client has never seen the handle's name.
	c2 := mustDial(t, srv, "4.0", nil)
	of, err := c2.Open(t.Context(), ents[0].Handle)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readAll(t, of, 100)); got != "hello, world\n" {
		t.Errorf("read %q", got)
	}
	if got := srv.Stats().OpenStates; got != 0 {
		t.Errorf("a handle without a name should read statelessly; server holds %d open states", got)
	}
}

func TestOpenViaReadDirHandles(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), nil)
	c := mustDial(t, srv, "4.0", nil)
	root, _ := c.Root(t.Context())
	list, _, _, err := c.ReadDir(t.Context(), root.Handle, 0, [8]byte{}, 8192)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Name != "hello.txt" {
			continue
		}
		of, err := c.Open(t.Context(), e.Handle)
		if err != nil {
			t.Fatal(err)
		}
		if srv.Stats().OpenStates != 1 {
			t.Error("a handle from READDIR should open with OPEN")
		}
		_ = of.Close(t.Context())
	}
}

// ---- recovery ----

func TestReadReopensAfterStateLoss(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		fault func(*nfstest.Faults)
	}{
		{"expired stateid", func(f *nfstest.Faults) { f.ExpiredOnce() }},
	}
	for _, tt := range tests {
		for _, version := range allVersions {
			t.Run(tt.name+"/"+version, func(t *testing.T) {
				t.Parallel()
				faults := new(nfstest.Faults)
				srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
				c := mustDial(t, srv, version, nil)
				of, _ := openByLookup(t, c, "hello.txt")
				tt.fault(faults)
				if got := string(readAll(t, of, 100)); got != "hello, world\n" {
					t.Errorf("read %q after the fault", got)
				}
				if got := srv.Stats().Ops[nfs4.OP_OPEN]; got != 2 {
					t.Errorf("OPEN ran %d times, want 2 (open and reopen)", got)
				}
			})
		}
	}
}

func TestSessionLossKeepsOpenFilesReadable(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.1", "4.2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
			c := mustDial(t, srv, version, nil)
			of, _ := openByLookup(t, c, "hello.txt")
			faults.BadSessionOnce()
			if got := string(readAll(t, of, 100)); got != "hello, world\n" {
				t.Errorf("read %q", got)
			}
			// The client ID survived, so the stateid is still good.
			if got := srv.Stats().Ops[nfs4.OP_OPEN]; got != 1 {
				t.Errorf("OPEN ran %d times, want 1", got)
			}
		})
	}
}

func TestClientIDLossReopensFiles(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.1", "4.2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
			c := mustDial(t, srv, version, nil)
			of, _ := openByLookup(t, c, "hello.txt")
			faults.BadSessionOnce()
			faults.StaleClientIDOnce() // the recovery's CREATE_SESSION fails
			if got := string(readAll(t, of, 100)); got != "hello, world\n" {
				t.Errorf("read %q", got)
			}
			if got := srv.Stats().Ops[nfs4.OP_OPEN]; got != 2 {
				t.Errorf("OPEN ran %d times, want 2: the file must be opened again under the new client ID", got)
			}
			if got := srv.Stats().Ops[nfs4.OP_EXCHANGE_ID]; got != 2 {
				t.Errorf("EXCHANGE_ID ran %d times, want 2", got)
			}
		})
	}
}

func TestChangedFileFailsReadsAfterStateLoss(t *testing.T) {
	t.Parallel()
	for _, version := range allVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			root := testFS()
			srv := nfstest.NewServer(t, root, &nfstest.Options{Faults: faults})
			c := mustDial(t, srv, version, nil)
			of, _ := openByLookup(t, c, "hello.txt")
			srv.Update(func() {
				root["hello.txt"] = &fstest.MapFile{Data: []byte("HELLO, WORLD\n"), ModTime: time.Now().Add(time.Hour)}
			})
			faults.ExpiredOnce()
			_, _, err := of.ReadAt(t.Context(), make([]byte, 100), 0)
			if !errors.Is(err, v4.ErrStateLost) || !errors.Is(err, fs.ErrClosed) {
				t.Fatalf("ReadAt error = %v, want ErrStateLost and ErrClosed", err)
			}
			if !strings.Contains(err.Error(), "changed") {
				t.Errorf("error %q does not say the file changed", err)
			}
			// The failure sticks.
			if _, _, err := of.ReadAt(t.Context(), make([]byte, 4), 0); !errors.Is(err, v4.ErrStateLost) {
				t.Errorf("second ReadAt error = %v", err)
			}
			if err := of.Close(t.Context()); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

func TestReadOfRemovedFileFails(t *testing.T) {
	t.Parallel()
	for _, version := range allVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			root := testFS()
			srv := nfstest.NewServer(t, root, &nfstest.Options{Faults: faults})
			c := mustDial(t, srv, version, nil)
			of, _ := openByLookup(t, c, "hello.txt")
			srv.Update(func() { delete(root, "hello.txt") })
			faults.ExpiredOnce()
			_, _, err := of.ReadAt(t.Context(), make([]byte, 100), 0)
			if !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("ReadAt error = %v, want ErrNotExist", err)
			}
		})
	}
}

func TestConnectionDropIsRepaired(t *testing.T) {
	t.Parallel()
	for _, version := range allVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults, MaxRead: 4})
			c := mustDial(t, srv, version, nil)
			of, h := openByLookup(t, c, "hello.txt")
			for _, drop := range []int{0, 1, 2} {
				before := srv.Stats().Connections
				faults.DropAfter(drop)
				p := make([]byte, 100)
				n, eof, err := of.ReadAt(t.Context(), p, 0)
				if err != nil || !eof || string(p[:n]) != "hello, world\n" {
					t.Fatalf("drop after %d replies: ReadAt = %q, %v, %v", drop, p[:n], eof, err)
				}
				if srv.Stats().Connections == before {
					t.Errorf("drop after %d replies: no new connection", drop)
				}
				faults.DropAfter(-1)
			}
			if _, err := c.GetAttr(t.Context(), h); err != nil {
				t.Errorf("GetAttr: %v", err)
			}
			if st := srv.Stats(); st.Clients != 1 {
				t.Errorf("server holds %d clients, want 1: reconnecting must not create a new one", st.Clients)
			}
		})
	}
}

func TestReconnectGivesUpAndRecovers(t *testing.T) {
	t.Parallel()
	for _, version := range allVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			// The 300ms retry budget also bounds the successful reconnect
			// at the end, so it runs on the bubble's clock.
			synctest.Test(t, func(t *testing.T) {
				faults := new(nfstest.Faults)
				srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults, Memory: true})
				var down atomic.Bool
				cfg := cfgFor(srv.Dial)
				dial := cfg.Dialer
				cfg.Dialer = func(ctx context.Context, n, a string) (net.Conn, error) {
					if down.Load() {
						return nil, errors.New("network down")
					}
					return dial(ctx, n, a)
				}
				cfg.RetryTimeout = 300 * time.Millisecond
				b, err := v4.Dial(t.Context(), cfg, version)
				if err != nil {
					t.Fatal(err)
				}
				c := b.(*v4.Client)
				defer c.Close(context.Background()) //nolint:errcheck // test
				root, _ := c.Root(t.Context())
				down.Store(true)
				faults.DropAfter(0)
				if _, err := c.GetAttr(t.Context(), root.Handle); err == nil || !strings.Contains(err.Error(), "network down") {
					t.Errorf("GetAttr while the network is down: error = %v", err)
				}
				down.Store(false)
				faults.DropAfter(-1)
				if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
					t.Errorf("GetAttr after the network came back: %v", err)
				}
			})
		})
	}
}

func TestGracePeriodIsWaitedOut(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.0", "4.1"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				faults := new(nfstest.Faults)
				srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults, Memory: true})
				c := mustDial(t, srv, version, nil)
				of, _ := openByLookup(t, c, "hello.txt")
				faults.ExpiredOnce()
				faults.Grace(300 * time.Millisecond) // OPEN answers GRACE until it ends
				if got := string(readAll(t, of, 100)); got != "hello, world\n" {
					t.Errorf("read %q", got)
				}
			})
		})
	}
}

func TestConcurrentReadsAcrossReopen(t *testing.T) {
	t.Parallel()
	for _, version := range allVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults, MaxRead: 3})
			c := mustDial(t, srv, version, nil)
			of, _ := openByLookup(t, c, "hello.txt")
			faults.ExpiredOnce()
			errs := make(chan error, 16)
			for range 16 {
				go func() {
					p := make([]byte, 100)
					n, _, err := of.ReadAt(t.Context(), p, 0)
					if err == nil && !bytes.Equal(p[:n], []byte("hello, world\n")) {
						err = fmt.Errorf("read %q", p[:n])
					}
					errs <- err
				}()
			}
			for range 16 {
				if err := <-errs; err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// ---- 4.0 lease ----

func TestLease40RenewalWhenIdle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Memory: true, LeaseTime: 10 * time.Second})
		b, err := v4.Dial(t.Context(), cfgFor(srv.Dial), "4.0")
		if err != nil {
			t.Fatal(err)
		}
		c := b.(*v4.Client)
		of, _ := openByLookup(t, c, "hello.txt")
		time.Sleep(time.Minute)
		synctest.Wait()
		st := srv.Stats()
		if st.Clients != 1 || st.OpenStates != 1 {
			t.Errorf("after a minute idle the server holds %d clients and %d open states, want 1 and 1", st.Clients, st.OpenStates)
		}
		if st.Ops[nfs4.OP_RENEW] < 5 {
			t.Errorf("RENEW ran %d times in a minute with a 10s lease", st.Ops[nfs4.OP_RENEW])
		}
		if got := string(readAll(t, of, 100)); got != "hello, world\n" {
			t.Errorf("read %q after idling", got)
		}
		if st.Ops[nfs4.OP_OPEN] != 1 {
			t.Errorf("OPEN ran %d times, want 1: the state must have survived", st.Ops[nfs4.OP_OPEN])
		}
		if err := c.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLease40TrafficRenewsImplicitly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Memory: true, LeaseTime: 30 * time.Second})
		b, err := v4.Dial(t.Context(), cfgFor(srv.Dial), "4.0")
		if err != nil {
			t.Fatal(err)
		}
		c := b.(*v4.Client)
		root, _ := c.Root(t.Context())
		for range 20 {
			time.Sleep(3 * time.Second) // less than lease/3
			if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
				t.Fatal(err)
			}
		}
		if got := srv.Stats().Ops[nfs4.OP_RENEW]; got != 0 {
			t.Errorf("RENEW ran %d times although requests kept arriving", got)
		}
		_ = c.Close(t.Context())
	})
}

func TestLease40ClientIDReplaced(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		faults := new(nfstest.Faults)
		srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Memory: true, LeaseTime: 10 * time.Second, Faults: faults})
		b, err := v4.Dial(t.Context(), cfgFor(srv.Dial), "4.0")
		if err != nil {
			t.Fatal(err)
		}
		c := b.(*v4.Client)
		of, _ := openByLookup(t, c, "hello.txt")
		faults.StaleClientIDOnce() // the next RENEW
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if got := srv.Stats().Ops[nfs4.OP_SETCLIENTID]; got != 2 {
			t.Errorf("SETCLIENTID ran %d times, want 2", got)
		}
		if got := string(readAll(t, of, 100)); got != "hello, world\n" {
			t.Errorf("read %q", got)
		}
		if got := srv.Stats().Ops[nfs4.OP_OPEN]; got != 2 {
			t.Errorf("OPEN ran %d times, want 2: the file reopens under the new client ID", got)
		}
		_ = c.Close(t.Context())
	})
}

func TestCloseStopsRenewal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Memory: true, LeaseTime: 10 * time.Second})
		b, err := v4.Dial(t.Context(), cfgFor(srv.Dial), "4.0")
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		before := srv.Stats().Ops[nfs4.OP_RENEW]
		time.Sleep(time.Hour)
		synctest.Wait() // a leaked renewal goroutine would keep the bubble busy
		if got := srv.Stats().Ops[nfs4.OP_RENEW]; got != before {
			t.Errorf("RENEW ran after Close")
		}
	})
}

// A port proxy in front of a restarting server accepts connections and
// drops them. Reconnecting must not settle for such a connection.
func TestReconnectSkipsConnectionsThatDie(t *testing.T) {
	t.Parallel()
	for _, version := range allVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			faults := new(nfstest.Faults)
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
			var deadDials atomic.Int32
			var armed atomic.Bool
			cfg := cfgFor(srv.Dial)
			dial := cfg.Dialer
			cfg.Dialer = func(ctx context.Context, n, a string) (net.Conn, error) {
				if armed.Load() && deadDials.Add(1) <= 2 {
					c, s := net.Pipe()
					_ = s.Close()
					return c, nil
				}
				return dial(ctx, n, a)
			}
			b, err := v4.Dial(t.Context(), cfg, version)
			if err != nil {
				t.Fatal(err)
			}
			c := b.(*v4.Client)
			defer c.Close(context.Background()) //nolint:errcheck // test
			root, _ := c.Root(t.Context())
			armed.Store(true)
			faults.DropAfter(0)
			if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
				t.Errorf("GetAttr: %v", err)
			}
			if deadDials.Load() < 3 {
				t.Errorf("%d dials, want the two dead connections to be skipped", deadDials.Load())
			}
		})
	}
}
