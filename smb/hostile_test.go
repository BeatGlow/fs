package smb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/spnego"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// aliceName is the user name alice as an NTLM message carries it
// (UTF-16LE), which tells the SESSION_SETUP that holds her response from
// the one that only negotiates.
var aliceName = []byte("a\x00l\x00i\x00c\x00e\x00")

// countLogins returns how many SESSION_SETUP requests of srv carried the
// name alice, one per login that sent a response.
func countLogins(srv *smbtest.Server) int {
	n := 0
	for _, r := range srv.Requests() {
		if r.Command == smbtest.CommandSessionSetup && bytes.Contains(r.Raw, aliceName) {
			n++
		}
	}
	return n
}

// dropAfterLogin returns a server option that, once armed is set, drops
// every connection as soon as a login as alice arrives on a connection
// after the first one: the server of an attacker that copied the GUID and
// forces a reconnect each time, to collect a response.
func dropAfterLogin(srv **smbtest.Server, armed *atomic.Bool) func(*smbtest.Options) {
	return func(o *smbtest.Options) {
		o.Fail = func(r smbtest.Request) uint32 {
			if armed.Load() && r.Command == smbtest.CommandSessionSetup && bytes.Contains(r.Raw, aliceName) {
				(*srv).DropConnections()
				return smbtest.StatusAccessDenied
			}
			return 0
		}
	}
}

// TestReloginBounded checks that a server that drops the connection after
// each login cannot make the client send its response again and again: a
// reconnect that loses the connection after the response went out is not
// retried within the call, and at most maxRelogins reconnects per FS send
// the credentials in reloginWindow.
func TestReloginBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var (
			srv   *smbtest.Server
			dial  pipeDialer
			armed atomic.Bool
		)
		srv, dial = authPipeServer(t, dropAfterLogin(&srv, &armed))
		f, err := Dial(t.Context(), "smb://alice:"+alicePassword+"@"+srv.Addr()+"/private", WithDialer(dial))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if n := countLogins(srv); n != 1 {
			t.Fatalf("%d logins after Dial, want 1", n)
		}
		armed.Store(true)
		for i := 1; i <= maxRelogins+3; i++ {
			srv.DropConnections()
			f.c.mu.Lock()
			cur := f.c.cur
			f.c.mu.Unlock()
			<-cur.conn.Done()
			start := time.Now()
			_, err := f.Stat("hello.txt")
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("Stat %d took %v; a lost relogin must not be retried until RetryTimeout", i, d)
			}
			switch {
			case i <= maxRelogins:
				if !errors.Is(err, errReloginLost) {
					t.Errorf("Stat %d = %v, want a lost relogin", i, err)
				}
			case !errors.Is(err, ErrReloginLimit) || !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "try again later"):
				t.Errorf("Stat %d = %v, want ErrAuth telling to try again later", i, err)
			}
		}
		if n, want := countLogins(srv), 1+maxRelogins; n != want {
			t.Errorf("%d logins as alice, want %d (the first and %d reconnects)", n, want, maxRelogins)
		}
	})
}

// TestReloginLostIsPermanent checks the first rule alone, with a single
// call: after the response was sent and the connection dropped, the call
// fails once instead of dialing again until RetryTimeout.
func TestReloginLostIsPermanent(t *testing.T) {
	t.Parallel()
	var (
		srv   *smbtest.Server
		armed atomic.Bool
	)
	srv = authServer(t, dropAfterLogin(&srv, &armed))
	f, err := Dial(t.Context(), "smb://alice:"+alicePassword+"@"+srv.Addr()+"/private?retrytimeout=30s")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	armed.Store(true)
	first := f.c.cur
	srv.DropConnections()
	<-first.conn.Done()
	if _, err := f.Stat("hello.txt"); !errors.Is(err, errReloginLost) {
		t.Fatalf("Stat = %v, want a lost relogin", err)
	}
	if n := countLogins(srv); n != 2 {
		t.Errorf("%d logins as alice, want 2", n)
	}
}

// TestReloginWindow checks that reconnects that send the credentials are
// counted per window, not per FS lifetime.
func TestReloginWindow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var l login
		for i := range maxRelogins {
			if !l.allowRelogin() {
				t.Fatalf("relogin %d refused", i+1)
			}
			time.Sleep(time.Minute)
		}
		if l.allowRelogin() {
			t.Fatal("relogin beyond the limit allowed")
		}
		time.Sleep(reloginWindow - maxRelogins*time.Minute)
		if !l.allowRelogin() {
			t.Error("relogin refused after the oldest one left the window")
		}
		if l.allowRelogin() {
			t.Error("relogin beyond the limit allowed after the window moved")
		}
	})
}

// TestUnsignedFSFollowsChangedServer checks the one case where a changed
// server gets a login: an FS that was never signed, and then only an
// anonymous one.
func TestUnsignedFSFollowsChangedServer(t *testing.T) {
	t.Parallel()
	start := func(o smbtest.Options) *smbtest.Server {
		o.Shares = map[string]gofs.FS{"share": testTree()}
		o.Users = map[string]string{"alice": alicePassword}
		o.Credits = 64
		srv, err := smbtest.NewServer(o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}
	a, b := start(smbtest.Options{}), start(smbtest.Options{ServerGUID: [16]byte{0xEE, 1}})
	var dials atomic.Int32
	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		addr := b.Addr()
		if dials.Add(1) == 1 {
			addr = a.Addr()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	f, err := Dial(t.Context(), "smb://nas/share", WithDialer(dialer), WithAllowUnsigned())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	first := f.c.cur
	a.DropConnections()
	<-first.conn.Done()
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("Stat after the change: %v", err)
	}
	if !f.c.cur.changed || !f.c.cur.sess.IsAnonymous() {
		t.Error("the new link is not an anonymous link to a changed server")
	}
	for _, r := range b.Requests() {
		if r.Command == smbtest.CommandSessionSetup && bytes.Contains(r.Raw, aliceName) {
			t.Error("the changed server got a login as alice")
		}
	}
}

// TestUpgradeBounded runs in a synctest bubble. It checks that a session upgrade waiting behind another
// one's prompt gives up at DialTimeout instead of waiting for the prompt.
func TestUpgradeBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := authPipeServer(t, func(o *smbtest.Options) {
			o.Shares = map[string]gofs.FS{"private": plainTree(), "private2": plainTree()}
			o.ShareUsers = map[string][]string{"private": {"alice"}, "private2": {"alice"}}
		})
		prompting, release := make(chan struct{}), make(chan struct{})
		var asked atomic.Int32
		creds := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			if asked.Add(1) == 1 {
				close(prompting)
			}
			<-release // a prompt that ignores its context
			return fs.Credentials{Username: "alice", Password: alicePassword}, nil
		})
		// The dial timeout bounds the second upgrade. The clock is fake, so it
		// can't run out during the first login.
		f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/?dialtimeout=2s", fs.WithCredentials(creds), WithAllowUnsigned(), WithDialer(dial))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = f.ReadFile("private/hello.txt")
		}()
		t.Cleanup(func() { close(release); <-done })
		<-prompting
		res := make(chan error, 1)
		go func() {
			_, err := f.ReadFile("private2/hello.txt")
			res <- err
		}()
		select {
		case err := <-res:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("ReadFile behind a prompt = %v, want DeadlineExceeded", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the second upgrade waits for the first one's prompt")
		}
		if n := asked.Load(); n != 1 {
			t.Errorf("provider asked %d times, want 1", n)
		}
	})
}

// fakeMech is a spnego.Mechanism whose Continue returns a fixed token.
type fakeMech struct {
	spnego.Mechanism
	out []byte
}

func (m fakeMech) Continue([]byte) ([]byte, error) { return m.out, nil }

// TestSentMechCharge checks that the relogin budget is charged once, when
// the response is produced, and that a refused charge drops the response.
func TestSentMechCharge(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		out          []byte
		allow        bool
		calls        int
		wantCharges  int
		wantErr      error
		wantAnswered bool
	}{
		{name: "no response, no charge", out: nil, allow: true, calls: 1, wantCharges: 0},
		{name: "response charges once", out: []byte{1}, allow: true, calls: 3, wantCharges: 1, wantAnswered: true},
		{name: "refused charge drops the response", out: []byte{1}, allow: false, calls: 1, wantCharges: 1, wantErr: ErrReloginLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			charges := 0
			m := &sentMech{Mechanism: fakeMech{out: tt.out}, charge: func() bool { charges++; return tt.allow }}
			var err error
			for range tt.calls {
				var out []byte
				out, err = m.Continue(nil)
				if err != nil && out != nil {
					t.Errorf("Continue returned a token with its error")
				}
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want %v", err, tt.wantErr)
			}
			if charges != tt.wantCharges {
				t.Errorf("charges = %d, want %d", charges, tt.wantCharges)
			}
			if m.answered.Load() != tt.wantAnswered {
				t.Errorf("answered = %v, want %v", m.answered.Load(), tt.wantAnswered)
			}
		})
	}
}

// TestLostAfterAnswer checks what counts as a relogin lost after the
// response went out: the caller's own cancellation does not.
func TestLostAfterAnswer(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name     string
		ctx      context.Context
		err      error
		answered bool
		want     bool
	}{
		{name: "eof after the response", ctx: context.Background(), err: io.EOF, answered: true, want: true},
		{name: "eof before the response", ctx: context.Background(), err: io.EOF, want: false},
		{name: "server refusal", ctx: context.Background(), err: ErrAuth, answered: true, want: false},
		{name: "caller cancelled", ctx: cancelled, err: context.Canceled, answered: true, want: false},
		{name: "deadline", ctx: context.Background(), err: context.DeadlineExceeded, answered: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := lostAfterAnswer(tt.ctx, tt.err, tt.answered); got != tt.want {
				t.Errorf("lostAfterAnswer = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestUpgradeRefusalBounded checks that a server that refuses every
// upgrade of a host-mode FS gets at most maxRelogins credential requests,
// whether the shares are opened one after another or at once.
func TestUpgradeRefusalBounded(t *testing.T) {
	t.Parallel()
	for _, concurrent := range []bool{false, true} {
		name := "sequential"
		if concurrent {
			name = "concurrent"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const shares = 5
			shs, users := map[string]gofs.FS{}, map[string][]string{}
			for i := range shares {
				n := fmt.Sprintf("priv%d", i)
				shs[n], users[n] = plainTree(), []string{"alice"}
			}
			srv := authServer(t, func(o *smbtest.Options) { o.Shares, o.ShareUsers = shs, users })
			rec := &recorder{answers: []fs.Credentials{{Username: "alice", Password: "wrong-password"}}}
			f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/?unsigned=true", fs.WithCredentials(rec))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			errs := make([]error, shares)
			var wg sync.WaitGroup
			for i := range shares {
				open := func() { _, errs[i] = f.ReadFile(fmt.Sprintf("priv%d/hello.txt", i)) }
				if concurrent {
					wg.Go(open)
				} else {
					open()
				}
			}
			wg.Wait()
			for i, err := range errs {
				if !errors.Is(err, ErrAuth) {
					t.Errorf("share %d: %v, want ErrAuth", i, err)
				}
			}
			if n := len(rec.attempts()); n > maxRelogins {
				t.Errorf("provider asked %d times, want at most %d", n, maxRelogins)
			}
		})
	}
}

// TestUpgradeDeclinedPromptNotRemembered checks that a provider that
// declines (the user cancelled a prompt) does not lock later upgrades out:
// nothing was sent, so there is no server refusal to remember.
func TestUpgradeDeclinedPromptNotRemembered(t *testing.T) {
	t.Parallel()
	srv := authServer(t, nil)
	rec := &recorder{
		answers: []fs.Credentials{{Username: "alice", Password: alicePassword}},
		err:     fs.ErrNoCredentials,
	}
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/?unsigned=true", fs.WithCredentials(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.ReadFile("private/hello.txt"); !errors.Is(err, ErrAuth) {
		t.Fatalf("declined prompt: %v, want ErrAuth", err)
	}
	rec.mu.Lock()
	rec.err = nil
	rec.mu.Unlock()
	if _, err := f.ReadFile("private/hello.txt"); err != nil {
		t.Errorf("after the user answers: %v", err)
	}
}

// TestUpgradeDeclinedPromptsNotCharged checks that declined prompts do not
// use up the upgrade budget: no response went out, so a user who declines
// many times and then gives the right password is let in.
func TestUpgradeDeclinedPromptsNotCharged(t *testing.T) {
	t.Parallel()
	srv := authServer(t, nil)
	rec := &recorder{
		answers: []fs.Credentials{{Username: "alice", Password: alicePassword}},
		err:     fs.ErrNoCredentials,
	}
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/?unsigned=true", fs.WithCredentials(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for i := range 2*maxRelogins + 2 {
		_, err := f.ReadFile("private/hello.txt")
		if !errors.Is(err, ErrAuth) || errors.Is(err, ErrReloginLimit) {
			t.Fatalf("declined prompt %d: %v, want ErrAuth without ErrReloginLimit", i, err)
		}
	}
	rec.mu.Lock()
	rec.err = nil
	rec.mu.Unlock()
	if _, err := f.ReadFile("private/hello.txt"); err != nil {
		t.Errorf("after the user answers: %v", err)
	}
}

// TestUpgradeChargedPerResponse checks that each response sent after the
// free first upgrade is charged, not each upgrade: a server that refuses
// twice and then drops the connection gets at most 3 responses from the
// free upgrade and maxRelogins from the rest, and the next upgrade fails
// with ErrReloginLimit without sending anything.
func TestUpgradeChargedPerResponse(t *testing.T) {
	t.Parallel()
	var (
		srv *smbtest.Server
		n   atomic.Int32
	)
	srv = authServer(t, func(o *smbtest.Options) {
		o.Fail = func(r smbtest.Request) uint32 {
			if r.Command != smbtest.CommandSessionSetup || !bytes.Contains(r.Raw, aliceName) {
				return 0
			}
			if n.Add(1)%3 == 0 {
				srv.DropConnections()
				return smbtest.StatusAccessDenied
			}
			return smbtest.StatusLogonFailure
		}
	})
	rec := &recorder{answers: []fs.Credentials{{Username: "alice", Password: alicePassword}}}
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/?unsigned=true", fs.WithCredentials(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var limited error
	for range 3 + maxRelogins + 3 {
		// Forget the remembered refusal, as if reloginWindow had passed
		// for it but not for the budget.
		f.c.mu.Lock()
		f.c.upErr = nil
		f.c.mu.Unlock()
		_, err := f.ReadFile("private/hello.txt")
		if err == nil {
			t.Fatal("ReadFile succeeded against a server that refuses every login")
		}
		if errors.Is(err, ErrReloginLimit) {
			limited = err
			// The call that used the budget up may have sent responses
			// (a dropped connection is not remembered, so it retries);
			// the next one must send none.
			sent := countLogins(srv)
			f.c.mu.Lock()
			f.c.upErr = nil
			f.c.mu.Unlock()
			if _, err := f.ReadFile("private/hello.txt"); !errors.Is(err, ErrReloginLimit) {
				t.Errorf("ReadFile with the budget used up = %v, want ErrReloginLimit", err)
			}
			if got := countLogins(srv); got != sent {
				t.Errorf("%d responses sent with the budget used up", got-sent)
			}
		}
	}
	if limited == nil {
		t.Fatal("no ErrReloginLimit")
	}
	if got, limit := countLogins(srv), 3+maxRelogins; got > limit {
		t.Errorf("%d responses sent, want at most %d", got, limit)
	}
	f.c.mu.Lock()
	remembered := f.c.upErr
	f.c.mu.Unlock()
	if errors.Is(remembered, ErrReloginLimit) {
		t.Error("ErrReloginLimit was remembered as a refusal")
	}
}

// slowPrompt answers the first prompt with alice and blocks the second
// until its context ends, as a user who takes longer than DialTimeout.
type slowPrompt struct {
	mu    sync.Mutex
	calls []int
}

func (p *slowPrompt) Credentials(ctx context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
	p.mu.Lock()
	p.calls = append(p.calls, req.Attempt)
	n := len(p.calls)
	p.mu.Unlock()
	if n == 2 {
		<-ctx.Done()
		return fs.Credentials{}, ctx.Err()
	}
	return fs.Credentials{Username: "alice", Password: "wrong"}, nil
}

// TestUpgradeTimeoutIsNotRemembered runs in a synctest bubble. It checks that a prompt that outlasts
// DialTimeout is not remembered as a refusal by the server: the next
// upgrade asks again instead of returning the stored error.
func TestUpgradeTimeoutIsNotRemembered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := authPipeServer(t, nil)
		p := &slowPrompt{}
		f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/?unsigned=true&dialtimeout=300ms", fs.WithCredentials(p), WithDialer(dial))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if _, err := f.ReadFile("private/hello.txt"); err == nil {
			t.Fatal("ReadFile succeeded with a wrong password")
		}
		f.c.mu.Lock()
		remembered := f.c.upErr
		f.c.mu.Unlock()
		if remembered != nil {
			t.Fatalf("a timed out prompt was remembered as a refusal: %v", remembered)
		}
		p.mu.Lock()
		before := len(p.calls)
		p.mu.Unlock()
		_, _ = f.ReadFile("private/hello.txt")
		p.mu.Lock()
		after := len(p.calls)
		p.mu.Unlock()
		if after == before {
			t.Error("the next upgrade did not ask the provider")
		}
	})
}
