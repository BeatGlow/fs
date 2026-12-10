package nfstest

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const lease = 10 * time.Second

func memOptions() *Options { return &Options{Memory: true, LeaseTime: lease} }

func TestLeaseExpiry40(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, 0, testFS(), memOptions())
		fh := e.fh("hello.txt")
		sid := e.openRead(fh, "o")
		read := func() nfs4.Nfsstat4 { return statusOf(e.do(opPutFH(fh), opRead(sid, 0, 5)).Ops[1]) }

		// RENEW keeps the lease alive past its original end
		time.Sleep(lease - time.Second)
		if st := e.call(0, renewOp(e.clientid)).Status; st != nfs4.NFS4_OK {
			t.Fatalf("RENEW: %v", st)
		}
		time.Sleep(lease - time.Second)
		// so does using the stateid
		if st := read(); st != nfs4.NFS4_OK {
			t.Fatalf("READ with a live lease: %v", st)
		}
		time.Sleep(lease - time.Second)
		if st := read(); st != nfs4.NFS4_OK {
			t.Fatalf("READ after another near-miss: %v", st)
		}
		if st := e.srv.Stats(); st.Clients != 1 || st.OpenStates != 1 {
			t.Fatalf("stats %+v", st)
		}

		// let the lease run out
		time.Sleep(lease + time.Second)
		if st := e.srv.Stats(); st.Clients != 0 || st.OpenStates != 0 {
			t.Errorf("stats after expiry %+v", st)
		}
		if st := e.call(0, renewOp(e.clientid)).Status; st != nfs4.NFS4ERR_EXPIRED {
			t.Errorf("RENEW after expiry: %v, want EXPIRED", st)
		}
		if st := read(); st != nfs4.NFS4ERR_EXPIRED {
			t.Errorf("READ with an expired stateid: %v, want EXPIRED", st)
		}
		closeOp := nfs4.NfsArgop4{Argop: nfs4.OP_CLOSE, Opclose: &nfs4.CLOSE4args{Seqid: nfs4.Seqid4(e.ownerSeq["o"] + 1), OpenStateid: sid}}
		if r := e.do(opPutFH(fh), closeOp); statusOf(r.Ops[1]) != nfs4.NFS4ERR_EXPIRED {
			t.Errorf("CLOSE with an expired stateid: %v", r.statuses())
		}
		if st := statusOf(e.open40(e.fh(), "hello.txt", "o2", nfs4.OPEN4_SHARE_ACCESS_READ, 0).Resarray[1]); st != nfs4.NFS4ERR_EXPIRED {
			t.Errorf("OPEN by an expired client: %v, want EXPIRED", st)
		}
		// anonymous reads need no lease
		if r := e.do(opPutFH(fh), opRead(anonymous, 0, 5)); r.Status != nfs4.NFS4_OK {
			t.Errorf("anonymous READ: %v", r.statuses())
		}
		// starting over gives a new client ID and works
		id := e.setClientID("test-client", [8]byte{1})
		if id == e.clientid {
			t.Error("client ID reused after expiry")
		}
		if st := e.call(0, renewOp(id)).Status; st != nfs4.NFS4_OK {
			t.Errorf("RENEW of the new client: %v", st)
		}
		if st := e.call(0, renewOp(e.clientid)).Status; st != nfs4.NFS4ERR_EXPIRED {
			t.Errorf("the old client ID came back: %v", st)
		}
	})
}

func TestUnconfirmedClientExpires40(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newBare(t, testFS(), memOptions())
		r := e.call(0, setClientIDOp([8]byte{1}, "late"))
		ok := r.Resarray[0].Opsetclientid.Resok4
		time.Sleep(lease + time.Second)
		if st := e.call(0, confirmOp(ok.Clientid, ok.SetclientidConfirm)).Status; st != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("late confirm: %v, want STALE_CLIENTID", st)
		}
	})
}

func TestLeaseExpirySessions(t *testing.T) {
	t.Parallel()
	for _, minor := range sessionMinors {
		t.Run(fmt.Sprint(minor), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, minor, testFS(), memOptions())
				fh := e.fh("hello.txt")
				sid := e.openRead(fh, "o")
				oldSession, oldClient := e.sid, e.clientid

				// SEQUENCE renews: an idle gap shorter than the lease is fine, many times over
				for range 4 {
					time.Sleep(lease - time.Second)
					if r := e.do(opPutRoot()); r.Status != nfs4.NFS4_OK {
						t.Fatalf("compound with a live lease: %v", r.statuses())
					}
				}
				if r := e.do(opPutFH(fh), opRead(sid, 0, 5)); r.Status != nfs4.NFS4_OK {
					t.Fatalf("READ with the open stateid: %v", r.statuses())
				}

				time.Sleep(lease + time.Second)
				if st := e.srv.Stats(); st.Clients != 0 || st.Sessions != 0 || st.OpenStates != 0 {
					t.Errorf("stats after expiry %+v", st)
				}
				e.nextSeq++
				if r := e.call(minor, e.sequence(0, e.nextSeq, false), &nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH}); r.Status != nfs4.NFS4ERR_BADSESSION {
					t.Errorf("SEQUENCE on an expired session: %v, want BADSESSION", r.Status)
				}
				if r := e.call(minor, e.createSessionArgs(nfs4.Clientid4(oldClient), 2)); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
					t.Errorf("CREATE_SESSION for an expired client: %v, want STALE_CLIENTID", r.Status)
				}

				// start over with the same owner: a new client; the old stateid is expired
				e.sid = e.createSession("test-client", [8]byte{1})
				e.nextSeq = 0
				if e.sid == oldSession || e.clientid == oldClient {
					t.Error("session or client reused after expiry")
				}
				if r := e.do(opPutFH(fh), opRead(sid, 0, 5)); statusOf(r.Ops[1]) != nfs4.NFS4ERR_EXPIRED {
					t.Errorf("READ with the stateid of an expired client: %v, want EXPIRED", r.statuses())
				}
				tr := e.do(nfs4.NfsArgop4{Argop: nfs4.OP_TEST_STATEID, OptestStateid: &nfs4.TESTSTATEID4args{Stateids: []nfs4.Stateid4{sid}}})
				if got := tr.Ops[0].OptestStateid.Resok4.StatusCodes; len(got) != 1 || got[0] != nfs4.NFS4ERR_EXPIRED {
					t.Errorf("TEST_STATEID: %v", got)
				}
				if st := e.srv.Stats(); st.Clients != 1 || st.Sessions != 1 {
					t.Errorf("stats %+v", st)
				}
			})
		})
	}
}

func TestIdleUnconfirmedClientExpires41(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newBare(t, testFS(), memOptions())
		e.minor = 1
		x := e.exchangeID("late", [8]byte{1})
		time.Sleep(lease + time.Second)
		if r := e.call(1, e.createSessionArgs(x.Clientid, uint32(x.Sequenceid))); r.Status != nfs4.NFS4ERR_STALE_CLIENTID {
			t.Errorf("CREATE_SESSION after the lease ran out: %v", r.Status)
		}
	})
}

func TestCloseStopsEverything(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := NewServer(t, testFS(), memOptions())
		var conns []*env
		for range 3 {
			e := &env{t: t, srv: s, cli: dialClient(t, s), minor: 0, ownerSeq: map[string]uint32{}, names: map[string]string{}, parents: map[string][]byte{}}
			e.establish()
			conns = append(conns, e)
		}
		if st := s.Stats(); st.OpenConns != 3 || st.Connections != 3 {
			t.Fatalf("stats %+v", st)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // every server goroutine is gone or the bubble would not end
		if st := s.Stats(); st.OpenConns != 0 {
			t.Errorf("%d connections after Close", st.OpenConns)
		}
		if _, err := s.Dial(); err == nil {
			t.Error("Dial after Close succeeded")
		}
		for _, e := range conns {
			<-e.cli.Done()
		}
		if err := s.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
}

func TestCloseTCP(t *testing.T) {
	t.Parallel()
	s := NewServer(t, testFS(), nil)
	if s.Addr() == "" || s.Addr() == "memory" {
		t.Fatalf("Addr = %q", s.Addr())
	}
	var clients []*env
	for range 3 {
		clients = append(clients, &env{t: t, srv: s, cli: dialClient(t, s), ownerSeq: map[string]uint32{}, names: map[string]string{}, parents: map[string][]byte{}})
	}
	for _, e := range clients {
		e.establish()
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, e := range clients {
		waitDone(t, e.cli)
	}
	if _, err := s.Dial(); err == nil {
		t.Error("Dial after Close succeeded")
	}
	if got := s.Stats().OpenConns; got != 0 {
		t.Errorf("%d connections after Close", got)
	}
}

func TestMemoryServerAddr(t *testing.T) {
	t.Parallel()
	s := NewServer(t, testFS(), &Options{Memory: true})
	if s.Addr() != "memory" {
		t.Errorf("Addr = %q", s.Addr())
	}
}

func TestConcurrentClients(t *testing.T) {
	t.Parallel()
	fsys := testFS()
	s := NewServer(t, fsys, &Options{MaxRead: 16 << 10, ReaddirMax: 50})
	var wg sync.WaitGroup
	for i := range 12 {
		minor := allMinors[i%3]
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := &env{t: t, srv: s, cli: dialClient(t, s), minor: minor, owner: fmt.Sprint("client-", i), ownerSeq: map[string]uint32{}, names: map[string]string{}, parents: map[string][]byte{}}
			e.establishQuiet()
			if e.failed {
				return
			}
			for range 5 {
				fh, ok := e.fhQuiet("big.bin")
				if !ok {
					return
				}
				got, ok := e.readAllQuiet(fh)
				if !ok || !bytes.Equal(got, fsys["big.bin"].Data) {
					t.Errorf("client %d read wrong data (%d bytes)", i, len(got))
					return
				}
			}
		}()
	}
	wg.Wait()
	if st := s.Stats(); st.Connections != 12 || st.Clients != 12 {
		t.Errorf("stats %+v", st)
	}
}
