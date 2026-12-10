package session_test

import (
	"context"
	"fmt"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// dialServer connects a session to an in-memory nfstest server.
func dialServer(t *testing.T, srv *nfstest.Server, minor uint32, mod func(*session.Config)) (*session.Session, *sunrpc.Client) {
	t.Helper()
	conn, err := srv.Dial()
	if err != nil {
		t.Fatal(err)
	}
	rpc := sunrpc.NewClient(conn, sunrpc.Config{Prog: nfs4.NFS4_PROGRAM, Vers: nfs4.NFS_V4})
	t.Cleanup(func() { _ = rpc.Close() })
	cfg := session.Config{
		Minor: minor,
		Caller: session.CallerFunc(func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
			return nfs4.Call(ctx, rpc, c)
		}),
		CallTimeout:  5 * time.Second,
		RetryTimeout: 5 * time.Second,
	}
	if mod != nil {
		mod(&cfg)
	}
	s, err := session.Create(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return s, rpc
}

func TestAgainstNFSTest(t *testing.T) {
	t.Parallel()
	for _, minor := range []uint32{1, 2} {
		t.Run(fmt.Sprintf("minor%d", minor), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := nfstest.NewServer(t, fstest.MapFS{"a.txt": {Data: []byte("hello")}}, &nfstest.Options{Memory: true, MaxSlots: 4})
				s, _ := dialServer(t, srv, minor, func(c *session.Config) { c.MaxSlots = 16 })
				if got := s.Slots(); got != 4 {
					t.Errorf("Slots() = %d, want the server's 4", got)
				}
				cp := new(nfs4.Compound).PutRootFH().Lookup("export").Lookup("a.txt").GetFH()
				res, err := s.Do(t.Context(), cp)
				if err != nil || res.Err() != nil {
					t.Fatalf("Do = %v, %v", err, res)
				}
				if fh, err := res.GetFH(3); err != nil || len(fh) == 0 {
					t.Errorf("GetFH(3) = %x, %v", fh, err)
				}
				if st := srv.Stats(); st.Clients != 1 || st.Sessions != 1 {
					t.Errorf("server holds %d clients and %d sessions, want 1 and 1", st.Clients, st.Sessions)
				}
				if err := s.Close(t.Context()); err != nil {
					t.Fatalf("Close: %v", err)
				}
				if st := srv.Stats(); st.Clients != 0 || st.Sessions != 0 {
					t.Errorf("after Close the server holds %d clients and %d sessions", st.Clients, st.Sessions)
				}
			})
		})
	}
}

// TestLeaseRenewalKeepsClientAlive runs on the fake clock: the server's
// lease is 10s, the client stays idle for a minute.
func TestLeaseRenewalKeepsClientAlive(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		renew     bool
		wantAlive int
	}{
		{name: "with renewal", renew: true, wantAlive: 1},
		{name: "without renewal", renew: false, wantAlive: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := nfstest.NewServer(t, fstest.MapFS{}, &nfstest.Options{Memory: true, LeaseTime: 10 * time.Second})
				s, _ := dialServer(t, srv, 1, nil)
				if tt.renew {
					s.SetLease(10 * time.Second)
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				if got := srv.Stats().Clients; got != tt.wantAlive {
					t.Errorf("live clients after a minute idle = %d, want %d", got, tt.wantAlive)
				}
				if tt.renew {
					if _, err := s.Do(t.Context(), new(nfs4.Compound).PutRootFH()); err != nil {
						t.Errorf("Do after idling: %v", err)
					}
				}
				_ = s.Close(t.Context())
			})
		})
	}
}

func TestNFSTestFaults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		fault func(*nfstest.Faults)
	}{
		{"bad session once", func(f *nfstest.Faults) { f.BadSessionOnce() }},
		{"delayed compounds", func(f *nfstest.Faults) { f.DelayCompounds(2) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				faults := new(nfstest.Faults)
				srv := nfstest.NewServer(t, fstest.MapFS{}, &nfstest.Options{Memory: true, Faults: faults})
				s, _ := dialServer(t, srv, 2, nil)
				tt.fault(faults)
				res, err := s.Do(t.Context(), new(nfs4.Compound).PutRootFH())
				if err != nil || res.Err() != nil {
					t.Fatalf("Do = %v, %v", err, res)
				}
				_ = s.Close(t.Context())
			})
		})
	}
}

func TestNFSTestStaleClientDuringRecovery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		faults := new(nfstest.Faults)
		srv := nfstest.NewServer(t, fstest.MapFS{}, &nfstest.Options{Memory: true, Faults: faults})
		replaced := 0
		s, _ := dialServer(t, srv, 1, func(c *session.Config) { c.Hooks.ClientIDReplaced = func() { replaced++ } })
		faults.BadSessionOnce()
		faults.StaleClientIDOnce() // hits the CREATE_SESSION of the recovery
		before := s.ClientID()
		if _, err := s.Do(t.Context(), new(nfs4.Compound).PutRootFH()); err != nil {
			t.Fatalf("Do: %v", err)
		}
		if s.ClientID() == before || replaced != 1 {
			t.Errorf("client ID %d -> %d, ClientIDReplaced %d, want a new client", before, s.ClientID(), replaced)
		}
		_ = s.Close(t.Context())
	})
}
