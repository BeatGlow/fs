package smb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	gofs "io/fs"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/spnego"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// The test accounts. The passwords are test values only.
const (
	alicePassword = "alice-secret-1"
	bobPassword   = "bob-secret-2"
)

// recorder is a CredentialsProvider that replays answers and records the
// requests.
type recorder struct {
	mu      sync.Mutex
	answers []fs.Credentials // answer i for attempt i+1; the last repeats
	err     error
	reqs    []fs.CredentialRequest
}

func (r *recorder) Credentials(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
	if r.err != nil {
		return fs.Credentials{}, r.err
	}
	return r.answers[min(len(r.reqs), len(r.answers))-1], nil
}

func (r *recorder) attempts() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []int
	for _, q := range r.reqs {
		out = append(out, q.Attempt)
	}
	return out
}

// logBuffer collects log output for the secrets check.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func authServer(t *testing.T, mod func(*smbtest.Options)) *smbtest.Server {
	t.Helper()
	srv, err := smbtest.NewServer(authOptions(mod))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// authOptions returns the options authServer starts its server with.
func authOptions(mod func(*smbtest.Options)) smbtest.Options {
	opts := smbtest.Options{
		Credits:    64,
		Users:      map[string]string{"alice": alicePassword, "bob": bobPassword},
		Shares:     map[string]gofs.FS{"share": testTree(), "private": testTree()},
		ShareUsers: map[string][]string{"private": {"alice"}},
	}
	if mod != nil {
		mod(&opts)
	}
	return opts
}

func TestLoginMatrix(t *testing.T) {
	t.Parallel()
	alice := fs.Credentials{Username: "alice", Password: alicePassword}
	wrong := fs.Credentials{Username: "alice", Password: "wrong-password"}
	bob := fs.Credentials{Username: "bob", Password: bobPassword}
	tests := []struct {
		name     string
		server   func(*smbtest.Options)
		user     string // URL userinfo, without @
		path     string
		answers  []fs.Credentials
		provErr  error
		opts     []fs.OpenOption
		want     error
		attempts []int
		guest    bool
		anon     bool
	}{
		{name: "anonymous", path: "/share?unsigned=true", anon: true},
		{name: "anonymous is refused by default", path: "/share", want: ErrUnsigned},
		{name: "anonymous is refused by default, unsigned error is an auth error", path: "/share", want: ErrAuth},
		{name: "anonymous accepted unsigned goes to the provider", path: "/share", answers: []fs.Credentials{alice}, attempts: []int{1}},
		{name: "unsigned as an option", path: "/share", opts: []fs.OpenOption{WithAllowUnsigned()}, anon: true},
		{name: "unsigned and sign contradict", path: "/share?unsigned=true&sign=true", want: gofs.ErrInvalid},
		{name: "anonymous refused, provider asked", server: deny, path: "/share", answers: []fs.Credentials{alice}, attempts: []int{1}},
		{name: "share refuses anonymous", path: "/private", answers: []fs.Credentials{alice}, attempts: []int{1}},
		{name: "share refuses anonymous, no provider", path: "/private?unsigned=true", want: ErrAuth},
		{name: "hidden share, no provider", server: hide, path: "/private?unsigned=true", want: gofs.ErrNotExist},
		{name: "hidden share asks the provider", server: hide, path: "/private", answers: []fs.Credentials{alice}, attempts: []int{1}},
		{name: "missing share with a user", path: "/nope", user: "alice:" + alicePassword, want: gofs.ErrNotExist},
		{name: "missing share names it", path: "/nope", user: "alice:" + alicePassword, want: errors.New(`share "nope" not found`)},
		{name: "missing share anonymous", path: "/nope?unsigned=true", want: gofs.ErrNotExist},
		{name: "url user asks the provider first", user: "alice", path: "/share", answers: []fs.Credentials{{Password: alicePassword}}, attempts: []int{1}},
		{name: "url password", user: "alice:" + alicePassword, path: "/private"},
		{name: "url password wrong", user: "alice:nope", path: "/private", want: ErrAuth},
		{name: "url user without password", user: "alice", path: "/private", want: ErrAuth},
		{name: "wrong password three times", path: "/private", answers: []fs.Credentials{wrong}, want: ErrAuth, attempts: []int{1, 2, 3}},
		{name: "second attempt works", path: "/private", answers: []fs.Credentials{wrong, alice}, attempts: []int{1, 2}},
		{name: "user not allowed", path: "/private", answers: []fs.Credentials{bob}, want: ErrAuth, attempts: []int{1, 2, 3}},
		{name: "provider gives up", path: "/private", provErr: fs.ErrNoCredentials, want: ErrAuth, attempts: []int{1}},
		{name: "provider fails", path: "/private", provErr: errors.New("keychain locked"), want: errors.New("keychain locked"), attempts: []int{1}},
		{name: "provider gives no user", path: "/private", answers: []fs.Credentials{{Password: "x"}}, want: ErrAuth, attempts: []int{1}},
		{name: "guest", server: mapGuest, user: "guest", path: "/share?unsigned=true", guest: true},
		{name: "guest is refused by default", server: mapGuest, user: "guest", path: "/share", want: ErrUnsigned},
		{name: "guest asks the provider by default", server: mapGuest, user: "guest", path: "/share", answers: []fs.Credentials{{Username: "alice", Password: alicePassword}}, attempts: []int{1}},
		{name: "user mapped to guest is refused", server: mapGuest, user: "carol:pw", path: "/share", want: ErrAuth},
		{name: "user mapped to guest is refused even when unsigned is allowed", server: mapGuest, user: "carol:pw", path: "/share?unsigned=true", want: errInsecureGuest},
		// A guest answer to a user login can be forged, so it is final and
		// the provider is asked once: it does not mean a wrong password.
		{name: "user mapped to guest asks the provider once", server: mapGuest, path: "/share", answers: []fs.Credentials{{Username: "carol", Password: "pw"}, alice}, want: errInsecureGuest, attempts: []int{1}},
		// With RequireSigning the session layer reports the forged guest
		// answer as an error of its own; it is just as final.
		{name: "require signing, user mapped to guest", server: mapGuest, user: "carol:pw", path: "/share?sign=true", want: errInsecureGuest},
		{name: "require signing, user mapped to guest asks the provider once", server: mapGuest, path: "/share?sign=true", answers: []fs.Credentials{{Username: "carol", Password: "pw"}, alice}, want: errInsecureGuest, attempts: []int{1}},
		{name: "require signing refuses anonymous", path: "/share?sign=true", want: ErrAuth},
		{name: "require signing refuses guest", server: mapGuest, user: "guest", path: "/share?sign=true", want: ErrAuth},
		{name: "require signing with a user", path: "/share?sign=true", answers: []fs.Credentials{alice}, attempts: []int{1}},
		{name: "domain from the url", user: "HOME;alice:" + alicePassword, path: "/private"},
		// The macOS SMB server completes without a mechListMIC (RFC 4178
		// section 5 c) III); the session is still signed.
		{name: "server omits its mechListMIC", server: omitMIC, user: "alice:" + alicePassword, path: "/private"},
		{name: "server omits its mechListMIC on 3.0.2", server: omitMIC, user: "alice:" + alicePassword, path: "/private?vers=3.0.2"},
		{name: "provider domain", path: "/private", answers: []fs.Credentials{{Username: "alice", Password: alicePassword, Domain: "OTHER"}}, attempts: []int{1}},
		// The NTLMv2 response names the host of the URL (MS-NLMP section
		// 3.1.5.1.2), which the server can check against its own names.
		{name: "target name is the url host", server: wantTarget("cifs/127.0.0.1"), user: "alice:" + alicePassword, path: "/private"},
		// MS-SMB2 section 3.2.5.3.1 lets the final response carry no
		// token. After request-mic the server's mechListMIC is still
		// required (RFC 4178 section 5), and a server that maps the user
		// to guest still only gets a refusal.
		{name: "server omits its final token", server: noFinalToken, user: "alice:" + alicePassword, path: "/private"},
		{name: "server omits its final token on 2.1", server: noFinalToken, user: "alice:" + alicePassword, path: "/private?vers=2.1"},
		{name: "request-mic, server omits its mechListMIC", server: requestMIC(omitMIC), user: "alice:" + alicePassword, path: "/private", want: spnego.ErrMissingMIC},
		{name: "request-mic, server omits its final token", server: requestMIC(noFinalToken), user: "alice:" + alicePassword, path: "/private", want: spnego.ErrMissingMIC},
		{name: "request-mic, final token on 3.0.2", server: requestMIC(nil), user: "alice:" + alicePassword, path: "/private?vers=3.0.2"},
		{name: "request-mic, user mapped to guest", server: requestMIC(mapGuest), path: "/private", answers: []fs.Credentials{{Username: "carol", Password: "pw"}, alice}, want: errInsecureGuest, attempts: []int{1}},
		{name: "request-mic, guest without a final token", server: requestMIC(func(o *smbtest.Options) { o.MapToGuest, o.OmitFinalToken = true, true }), user: "guest", path: "/share?unsigned=true", guest: true},
		{name: "target name of another server", server: wantTarget("cifs/other"), user: "alice:" + alicePassword, path: "/private", want: ErrAuth},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := authServer(t, tt.server)
			var logs logBuffer
			opts := append(slices.Clone(tt.opts), fs.WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
			var rec *recorder
			if tt.answers != nil || tt.provErr != nil {
				rec = &recorder{answers: tt.answers, err: tt.provErr}
				opts = append(opts, fs.WithCredentials(rec))
			}
			user := ""
			if tt.user != "" {
				user = tt.user + "@"
			}
			f, err := Dial(t.Context(), "smb://"+user+srv.Addr()+tt.path, opts...)
			if rec != nil && !slices.Equal(rec.attempts(), tt.attempts) {
				t.Errorf("attempts = %v, want %v", rec.attempts(), tt.attempts)
			}
			if rec != nil {
				for _, q := range rec.reqs {
					if q.Addr != srv.Addr() {
						t.Errorf("credential request Addr = %q, want %q", q.Addr, srv.Addr())
					}
					if q.Name != "" || q.Source != "" {
						t.Errorf("credential request names %q from %q; the discover package sets those", q.Name, q.Source)
					}
					if _, ok := q.URL.User.Password(); ok {
						t.Errorf("credential request URL %v carries a password", q.URL)
					}
				}
			}
			for _, secret := range []string{alicePassword, bobPassword, "wrong-password"} {
				if strings.Contains(logs.String(), secret) {
					t.Errorf("log carries a password: %s", logs.String())
				}
				if err != nil && strings.Contains(err.Error(), secret) {
					t.Errorf("error carries a password: %v", err)
				}
			}
			switch {
			case tt.want == nil && err != nil:
				t.Fatalf("Dial: %v", err)
			case tt.want == nil:
			case errors.Is(err, tt.want), err != nil && err.Error() != "" && strings.Contains(err.Error(), tt.want.Error()):
				return
			default:
				t.Fatalf("Dial = %v, want %v", err, tt.want)
			}
			defer func() { _ = f.Close() }()
			s := f.c.cur.sess
			if s.IsGuest() != tt.guest || (s.IsAnonymous() || !s.Signed()) != (tt.anon || tt.guest) {
				t.Errorf("guest %v, anonymous %v, signed %v", s.IsGuest(), s.IsAnonymous(), s.Signed())
			}
			if _, err := f.ReadFile("hello.txt"); err != nil {
				t.Errorf("ReadFile: %v", err)
			}
			// Every request after login on a user session is signed or,
			// by default on 3.x, encrypted instead.
			if s.Signed() {
				for _, r := range srv.Requests() {
					if r.SessionID == s.ID && r.Command != 1 && !r.Encrypted && (!r.Signed || !r.SignatureOK) {
						t.Errorf("command %d: signed %v, signature ok %v", r.Command, r.Signed, r.SignatureOK)
					}
				}
			}
		})
	}
}

func deny(o *smbtest.Options)     { o.DenyAnonymous = true }
func hide(o *smbtest.Options)     { o.HideDeniedShares = true }
func mapGuest(o *smbtest.Options) { o.MapToGuest = true }
func omitMIC(o *smbtest.Options)  { o.OmitMechListMIC = true }

func noFinalToken(o *smbtest.Options) { o.OmitFinalToken = true }

// requestMIC returns a server option that answers with request-mic and
// then applies mod, if any.
func requestMIC(mod func(*smbtest.Options)) func(*smbtest.Options) {
	return func(o *smbtest.Options) {
		o.RequestMIC = true
		if mod != nil {
			mod(o)
		}
	}
}

// wantTarget returns a server option that accepts user logons naming spn
// only.
func wantTarget(spn string) func(*smbtest.Options) {
	return func(o *smbtest.Options) { o.TargetName = spn }
}

// TestTamperedSignature flips one bit of a signed READ response: the
// client must drop the connection instead of using the data, and must not
// retry the read. The next call runs on a new connection, whose responses
// are checked again. Encryption is off, so the responses are signed rather
// than encrypted.
func TestTamperedSignature(t *testing.T) {
	t.Parallel()
	const cmdRead = 8
	srv := authServer(t, func(o *smbtest.Options) {
		o.Mutate = func(resp []byte) []byte {
			if len(resp) >= 64 && binary.LittleEndian.Uint16(resp[12:]) == cmdRead && binary.LittleEndian.Uint32(resp[16:])&8 != 0 {
				resp[48] ^= 1
			}
			return resp
		}
	})
	f, err := Dial(t.Context(), "smb://alice:"+alicePassword+"@"+srv.Addr()+"/share?encrypt=off")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	first := f.c.cur
	if _, err := f.ReadFile("hello.txt"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("ReadFile = %v, want ErrProtocol", err)
	}
	if !first.dead() {
		t.Error("the connection is still up after a bad signature")
	}
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("Stat after the bad signature: %v", err)
	}
	if f.c.cur == first {
		t.Error("Stat ran on the connection that saw the bad signature")
	}
}

// TestValidateNegotiate checks the 3.0 downgrade protection.
func TestValidateNegotiate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		vers string
		bad  bool
		want error
	}{
		{"3.0", false, nil},
		{"3.0.2", false, nil},
		{"3.0", true, session.ErrDowngrade},
		{"3.0.2", true, session.ErrDowngrade},
		{"3.1.1", true, nil}, // 3.1.1 relies on the preauth hash instead
	} {
		srv := authServer(t, func(o *smbtest.Options) { o.BadValidateNegotiate = tt.bad })
		f, err := Dial(t.Context(), "smb://alice:"+alicePassword+"@"+srv.Addr()+"/share?vers="+tt.vers+",2.1")
		if tt.want == nil {
			if err != nil {
				t.Errorf("%s bad=%v: %v", tt.vers, tt.bad, err)
				continue
			}
			_ = f.Close()
			continue
		}
		if !errors.Is(err, tt.want) {
			t.Errorf("%s bad=%v: Dial = %v, want %v", tt.vers, tt.bad, err, tt.want)
		}
	}
}

// stallConn drops everything the server sends once stalled is set, like
// a server that has stopped answering, until the client closes it.
type stallConn struct {
	net.Conn
	stalled *atomic.Bool
	once    sync.Once
	done    chan struct{}
}

func (c *stallConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.stalled.Load() {
		<-c.done
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *stallConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// TestCallTimeout checks that a server that stops answering cannot hang
// an operation past CallTimeout. It runs in a synctest bubble, so the
// operation must end exactly at CallTimeout.
func TestCallTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const callTimeout = 200 * time.Millisecond
		srv, pipe := authPipeServer(t, nil)
		var stalled atomic.Bool
		dial := WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := pipe(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &stallConn{Conn: c, stalled: &stalled, done: make(chan struct{})}, nil
		})
		f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share?timeout=200ms", dial, WithAllowUnsigned())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		stalled.Store(true)
		start := time.Now()
		if _, err := f.Stat("hello.txt"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Stat on a stalled server = %v, want DeadlineExceeded", err)
		}
		if d := time.Since(start); d != callTimeout {
			t.Errorf("Stat took %v, want the %v CallTimeout", d, callTimeout)
		}
	})
}

func TestEncryptedLogin(t *testing.T) {
	t.Parallel()
	alice := fs.Credentials{Username: "alice", Password: alicePassword}
	encryptAll := func(o *smbtest.Options) { o.EncryptData = true }
	encryptPrivate := func(o *smbtest.Options) { o.EncryptShares = []string{"private"} }
	tests := []struct {
		name     string
		server   func(*smbtest.Options)
		path     string
		answers  []fs.Credentials
		want     error
		sessEnc  bool
		treeEnc  bool
		attempts int
		plain    bool // anonymous, without keys
	}{
		{name: "server encrypts the session", server: encryptAll, path: "/private", answers: []fs.Credentials{alice}, sessEnc: true, attempts: 1},
		// EncryptData applies to sessions with keys only, so an anonymous
		// session stays in the clear (MS-SMB2 section 3.3.5.5.3 step 10).
		{name: "anonymous on an encrypting server", server: encryptAll, path: "/share?unsigned=true", answers: []fs.Credentials{alice}, plain: true},
		{name: "encrypted share", server: encryptPrivate, path: "/private?encrypt=off", answers: []fs.Credentials{alice}, treeEnc: true, attempts: 1},
		{name: "encrypts by default", path: "/private", answers: []fs.Credentials{alice}, sessEnc: true, attempts: 1},
		{name: "encrypt=off", path: "/private?encrypt=off", answers: []fs.Credentials{alice}, attempts: 1},
		{name: "encrypt=off obeys the server", server: encryptAll, path: "/private?encrypt=off", answers: []fs.Credentials{alice}, sessEnc: true, attempts: 1},
		{name: "2.1 stays in the clear by default", path: "/private?vers=2.1", answers: []fs.Credentials{alice}, plain: true, attempts: 1},
		{name: "client requires encryption", path: "/share?encrypt=on", answers: []fs.Credentials{alice}, sessEnc: true, attempts: 1},
		{name: "encrypt=on refuses anonymous without a provider", path: "/share?encrypt=on&unsigned=true", want: ErrAuth},
		{name: "encrypt=on refuses 2.1", path: "/share?encrypt=on&vers=2.1", answers: []fs.Credentials{alice}, want: session.ErrEncryptionUnavailable, attempts: 1},
		{name: "encrypt=on refuses guest", server: mapGuest, path: "/share?encrypt=on", answers: []fs.Credentials{{Username: "guest"}}, want: ErrAuth, attempts: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := authServer(t, tt.server)
			var opts []fs.OpenOption
			rec := &recorder{answers: tt.answers}
			if tt.answers != nil {
				opts = append(opts, fs.WithCredentials(rec))
			}
			f, err := Dial(t.Context(), "smb://"+srv.Addr()+tt.path, opts...)
			if got := len(rec.attempts()); got != tt.attempts {
				t.Errorf("provider asked %d times, want %d", got, tt.attempts)
			}
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("Dial = %v, want %v", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = f.Close() }()
			s, tr := f.c.cur.sess, f.c.cur.tree
			if s.Encrypted != tt.sessEnc || tr.Encrypted != tt.treeEnc || (s.Cipher == 0) != tt.plain {
				t.Errorf("session encrypted %v, tree encrypted %v, cipher %d", s.Encrypted, tr.Encrypted, s.Cipher)
			}
			sub, err := f.Sub("dir")
			if err != nil {
				t.Fatal(err)
			}
			if err := fstest.TestFS(sub, "a.txt", "sub/deep.txt"); err != nil {
				t.Fatal(err)
			}
			for _, r := range srv.Requests() {
				if r.SessionID != s.ID || r.Command == uint16(wire.CmdSessionSetup) {
					continue
				}
				want := tt.sessEnc || (tt.treeEnc && r.TreeID == tr.ID && r.Command != uint16(wire.CmdTreeConnect))
				if r.Encrypted != want {
					t.Errorf("command %d: encrypted %v, want %v", r.Command, r.Encrypted, want)
				}
			}
		})
	}
}

// TestForgedGuestWithEncryption checks that a user login answered with an
// unsigned guest session that also sets ENCRYPT_DATA is the final
// insecure-guest refusal, not an encryption error that a retry could
// follow.
func TestForgedGuestWithEncryption(t *testing.T) {
	t.Parallel()
	const cmdSessionSetup = 1
	srv := authServer(t, func(o *smbtest.Options) {
		o.MapToGuest = true
		o.Mutate = func(resp []byte) []byte {
			if len(resp) >= 68 && binary.LittleEndian.Uint16(resp[12:]) == cmdSessionSetup && binary.LittleEndian.Uint32(resp[8:]) == 0 {
				binary.LittleEndian.PutUint16(resp[66:], binary.LittleEndian.Uint16(resp[66:])|wire.SessionFlagEncryptData)
			}
			return resp
		}
	})
	rec := &recorder{answers: []fs.Credentials{{Username: "carol", Password: "pw"}, {Username: "alice", Password: alicePassword}}}
	_, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share", fs.WithCredentials(rec))
	if !errors.Is(err, errInsecureGuest) {
		t.Fatalf("Dial = %v, want errInsecureGuest", err)
	}
	if got := rec.attempts(); !slices.Equal(got, []int{1}) {
		t.Errorf("provider asked for attempts %v, want [1]", got)
	}
}
