package smb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/internal/spnego"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// maxAttempts bounds how often the credentials provider is asked.
const maxAttempts = 3

// guestUser is the user name that asks for the server's guest account.
const guestUser = "guest"

// maxRelogins is how many reconnects of one FS may send the saved
// credentials within reloginWindow. Each one hands a server, which a
// spoofer can be, a fresh NTLMv2 response to crack or relay, and a spoofer
// can force as many reconnects as it likes by dropping the connection.
const (
	maxRelogins   = 3
	reloginWindow = 10 * time.Minute
)

// login runs the authentication policy for one share:
// anonymous first when the URL names no user, the credentials provider
// when the server refuses, at most maxAttempts tries, and the credentials
// that worked kept for the life of the FS. An unsigned session (anonymous,
// guest) is refused unless Options.AllowUnsigned says otherwise.
type login struct {
	o    *Options
	u    *url.URL // the URL being opened, for credential requests
	host string
	log  logx.Logger

	// accepted are the credentials of the current session, once a user
	// login succeeded. A reconnect logs in with them again.
	accepted atomic.Pointer[ntlm.Credentials]

	// upgraded is set when the first upgrade starts.
	upgraded atomic.Bool

	// mu guards relogins, the times of the recent reconnects that sent
	// the saved credentials.
	mu       sync.Mutex
	relogins []time.Time
}

// allowRelogin records a reconnect that sends the saved credentials and
// reports whether it stays within maxRelogins per reloginWindow.
func (l *login) allowRelogin() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.relogins = slices.DeleteFunc(l.relogins, func(t time.Time) bool { return now.Sub(t) >= reloginWindow })
	if len(l.relogins) >= maxRelogins {
		return false
	}
	l.relogins = append(l.relogins, now)
	return true
}

// sentMech wraps an NTLM mechanism and notes when it produced the token
// that carries the response to the server's challenge: from then on a
// server holds something that can be cracked or relayed.
//
// charge, when set, is called once when the response is produced, before
// it can be sent. If it returns false the response is dropped and
// Continue fails with [ErrReloginLimit], so nothing leaves the client.
type sentMech struct {
	spnego.Mechanism
	charge   func() bool
	answered atomic.Bool
}

func (m *sentMech) Continue(in []byte) ([]byte, error) {
	out, err := m.Mechanism.Continue(in)
	if err == nil && len(out) > 0 && !m.answered.Load() {
		if m.charge != nil && !m.charge() {
			return nil, ErrReloginLimit
		}
		m.answered.Store(true)
	}
	return out, err
}

// connect logs in on conn and connects to share.
//
// addr is the "ip:port" of conn's server, for credential requests.
func (l *login) connect(ctx context.Context, conn *session.Conn, addr, share string) (*session.Session, *session.Tree, error) {
	if l.o.User == "" {
		s, t, err := l.try(ctx, conn, ntlm.NewAnonymous(l.o.ClientName), true, false, share)
		if err == nil {
			return s, t, nil
		}
		if !retryable(err, true) {
			return nil, nil, l.final(err, share, false)
		}
		if l.o.creds == nil {
			return nil, nil, l.final(err, share, true)
		}
		s, t, _, err = l.users(ctx, conn, addr, share, err, false)
		return s, t, err
	}
	s, t, _, err := l.users(ctx, conn, addr, share, nil, false)
	return s, t, err
}

// relogin logs in on conn after a reconnect, as the FS was logged in
// before: with the credentials that were accepted, or anonymously when
// none were. It never asks the credentials provider, so a lost connection
// cannot turn into a password prompt, and a refusal is final.
//
// A reconnect that sends the credentials is limited: at most maxRelogins
// per reloginWindow, and one that loses the connection after the response
// went out is not tried again within the same call (errReloginLost). The
// next operation dials again; the budget is what bounds how often. The
// server's GUID is not authenticated, so a spoofer that copies it and
// drops connections would otherwise collect a fresh NTLMv2 response each
// time.
func (l *login) relogin(ctx context.Context, conn *session.Conn, share string) (*session.Session, *session.Tree, error) {
	if c := l.accepted.Load(); c != nil {
		guest := strings.EqualFold(c.User, guestUser) && c.Password == ""
		// The budget is charged when the response is produced, so a
		// connection that fails before the challenge costs nothing.
		mech := &sentMech{Mechanism: ntlm.NewClient(*c, l.o.ClientName, l.spn())}
		if !guest {
			mech.charge = l.allowRelogin
		}
		s, t, err := l.try(ctx, conn, mech, guest, c.Password == "", share)
		if err != nil {
			if errors.Is(err, ErrReloginLimit) {
				return nil, nil, err
			}
			if !guest && lostAfterAnswer(ctx, err, mech.answered.Load()) {
				return nil, nil, fmt.Errorf("%w: %w", errReloginLost, err)
			}
			return nil, nil, l.final(err, share, false)
		}
		return s, t, nil
	}
	s, t, err := l.try(ctx, conn, ntlm.NewAnonymous(l.o.ClientName), true, false, share)
	if err != nil {
		return nil, nil, l.final(err, share, true)
	}
	return s, t, nil
}

// errReloginLost reports a reconnect that lost the connection after it
// sent the saved credentials' response. It is permanent: trying again
// would hand the response to whoever caused the loss once more.
var errReloginLost = errors.New("smb: connection lost while logging in again; not retried in this call")

// connectionLost reports whether err is a failure of the connection (it
// ended, broke or timed out) rather than an answer of the server.
func connectionLost(err error) bool {
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, session.ErrClosed) ||
		errors.Is(err, session.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) || errors.As(err, &ne)
}

// lostAfterAnswer reports whether err is a lost connection after the
// response went out. The caller giving up (its ctx is cancelled) is not a
// lost connection: the cancellation is the caller's, not the server's.
func lostAfterAnswer(ctx context.Context, err error, answered bool) bool {
	return answered && connectionLost(err) && !errors.Is(ctx.Err(), context.Canceled)
}

// upgrade replaces a refused anonymous or guest session: it logs in with
// credentials from the provider on conn and connects to share. refused
// is the error of the weak session. Without a provider, or when the URL
// named a user (whose login is already in use), it returns refused
// converted as connect would.
//
// The first upgrade of an FS is free. After it, every response sent to
// the server (not every upgrade, and not a declined prompt) counts against
// the budget of relogins, so that a server that refuses every login cannot
// make the client send credentials again and again (see core.upgrade).
//
// sent reports whether a response to the server's challenge went out, so
// that the caller can remember a refusal that cost credentials.
func (l *login) upgrade(ctx context.Context, conn *session.Conn, addr, share string, refused error) (s *session.Session, t *session.Tree, sent bool, err error) {
	if l.o.creds == nil || l.o.User != "" || !retryable(refused, true) {
		return nil, nil, false, l.final(refused, share, l.o.creds == nil)
	}
	charged := l.upgraded.Swap(true)
	return l.users(ctx, conn, addr, share, refused, charged)
}

// users runs the credentials loop for share. lastErr is the refusal that
// led here, if any. With charged set, each response sent is charged to the
// relogin budget when it is produced. sent reports whether any response
// went out.
func (l *login) users(ctx context.Context, conn *session.Conn, addr, share string, lastErr error, charged bool) (*session.Session, *session.Tree, bool, error) {
	sent, answered := false, false
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		c, req, err := l.credentials(ctx, addr, attempt)
		if errors.Is(err, fs.ErrNoCredentials) {
			if !sent {
				// Nothing was sent: the caller must not treat this as a
				// server refusal (see core.upgrade).
				if lastErr == nil {
					return nil, nil, answered, fmt.Errorf("%w: no credentials for %s: %w", ErrAuth, l.host, fs.ErrNoCredentials)
				}
				return nil, nil, answered, fmt.Errorf("%w: %w", l.final(lastErr, share, false), fs.ErrNoCredentials)
			}
			break
		}
		if err != nil {
			return nil, nil, answered, err
		}
		guest := strings.EqualFold(c.User, guestUser) && c.Password == ""
		sent = true
		mech := &sentMech{Mechanism: ntlm.NewClient(c, l.o.ClientName, l.spn())}
		if charged && !guest {
			mech.charge = l.allowRelogin
		}
		s, t, err := l.try(ctx, conn, mech, guest, c.Password == "", share)
		answered = answered || mech.answered.Load()
		l.report(ctx, req, err)
		if err == nil {
			l.accepted.Store(&c)
			return s, t, answered, nil
		}
		if errors.Is(err, ErrReloginLimit) {
			return nil, nil, answered, ErrReloginLimit
		}
		if !retryable(err, guest) {
			return nil, nil, answered, l.final(err, share, false)
		}
		lastErr = err
		l.log.Debug(ctx, "smb login refused", slog.Int("attempt", attempt), slog.Any(logx.KeyErr, err))
		if l.o.creds == nil {
			break
		}
	}
	if lastErr == nil {
		return nil, nil, answered, fmt.Errorf("%w: no credentials for %s", ErrAuth, l.host)
	}
	return nil, nil, answered, l.final(lastErr, share, false)
}

// report tells the credentials provider, if it is a
// [fs.CredentialObserver], how the server took the answer that try just
// sent, once per answer. err is the result of try. It reports nothing
// for answers that did not come from the provider (a password in the URL),
// and nothing when the outcome says nothing about the password: a lost
// connection, a timeout, a protocol error, or a session the client refused
// itself (unsigned, guest, empty password under [EncryptOn]).
func (l *login) report(ctx context.Context, req fs.CredentialRequest, err error) {
	if l.o.creds == nil {
		return
	}
	obs, ok := l.o.creds.(fs.CredentialObserver)
	if !ok {
		return
	}
	if accepted, known := loginOutcome(err); known {
		obs.CredentialResult(ctx, req, accepted)
	}
}

// loginOutcome classifies the error of try. known is false when the
// server neither accepted nor refused the credentials. A failure at the
// share stage means the session setup worked, so the server accepted the
// credentials even though it refused the share.
func loginOutcome(err error) (accepted, known bool) {
	if err == nil {
		return true, true
	}
	var le *loginError
	if !errors.As(err, &le) {
		return false, false
	}
	if le.stage == "share" {
		return true, true
	}
	var se *session.StatusError
	if errors.As(le.err, &se) && isAuthStatus(se.Status) {
		return false, true
	}
	return false, false
}

// credentials returns the credentials for one attempt: from the provider
// when there is one, otherwise from the URL and options (first attempt
// only), and the request the provider was asked, which is the zero value
// without a provider. addr is the address of the server being logged in
// to. The request leaves Name and Source empty; package discover fills
// them.
func (l *login) credentials(ctx context.Context, addr string, attempt int) (ntlm.Credentials, fs.CredentialRequest, error) {
	c := ntlm.Credentials{User: l.o.User, Domain: l.o.Domain, Password: l.o.password}
	if l.o.creds == nil {
		switch {
		case attempt > 1 || c.User == "":
			return c, fs.CredentialRequest{}, fs.ErrNoCredentials
		case !l.o.hasPassword && !strings.EqualFold(c.User, guestUser):
			return c, fs.CredentialRequest{}, fmt.Errorf("%w: no password for %q (pass fs.WithCredentials)", ErrAuth, c.User)
		}
		return c, fs.CredentialRequest{}, nil
	}
	req := fs.CredentialRequest{URL: fs.RequestURL(l.u), Attempt: attempt, Addr: addr}
	got, err := l.o.creds.Credentials(ctx, req)
	if err != nil {
		return c, req, err
	}
	if got.Username != "" {
		c.User = got.Username
	}
	if got.Domain != "" {
		c.Domain = got.Domain
	}
	c.Password = got.Password
	if c.User == "" {
		return c, req, fmt.Errorf("%w: the credentials provider gave no user name", ErrAuth)
	}
	return c, req, nil
}

// spn returns the service principal name NTLM sends as MsvAvTargetName:
// "cifs/" and the host of the URL, as the user wrote it. It is never a
// name the server or a resolver supplied, so a server that relays the
// login cannot make the response name the server it relays to.
func (l *login) spn() string {
	return "cifs/" + l.host
}

// try runs one SESSION_SETUP and TREE_CONNECT. A session whose tree
// connect fails is logged off. weak marks anonymous and guest logins,
// for which a missing share may only mean "not for you". empty marks a
// login with an empty password: its NTLMv2 keys derive from values that
// are on the wire, so whatever the server signs proves nothing, and the
// session counts as unsigned (see [session.Session.Weak]).
func (l *login) try(ctx context.Context, conn *session.Conn, mech spnego.Mechanism, weak, empty bool, share string) (*session.Session, *session.Tree, error) {
	s, err := conn.SessionSetup(ctx, mech)
	if err != nil {
		// With RequireSigning the session layer reports a guest or null
		// answer as ErrSigningUnavailable. A user login can only get that
		// when the (unsigned, so forgeable) answer turned it into a guest
		// session: the same final refusal as below, not a wrong password.
		if !weak && (errors.Is(err, session.ErrSigningUnavailable) || errors.Is(err, session.ErrUnsignedGuest)) {
			return nil, nil, &loginError{stage: "login", err: errInsecureGuest}
		}
		return nil, nil, &loginError{stage: "login", err: err}
	}
	// A login with a user name must give a signed user session. A server
	// that maps it to guest (Samba's "map to guest = bad password") would
	// otherwise hand out an unsigned session for the wrong account, which
	// is what Windows calls an insecure guest logon. The guest flag of an
	// unsigned response can be forged, so the refusal is final: asking the
	// provider again would only let a spoofer burn password attempts.
	if !weak && !s.Signed() {
		_ = s.Logoff(ctx)
		return nil, nil, &loginError{stage: "login", err: errInsecureGuest}
	}
	if empty {
		// Its keys derive from values on the wire: signing proves nothing,
		// and an eavesdropper can decrypt what it encrypts.
		s.Weak = true
		if l.o.Encryption == EncryptOn {
			_ = s.Logoff(ctx)
			return nil, nil, &loginError{stage: "login", err: errEmptyPasswordNoEncrypt}
		}
		// The session layer has already warned about a session without
		// keys; one with keys gets its warning here.
		if l.o.AllowUnsigned && (!weak || s.Signed()) {
			l.log.Warn(ctx, "smb login with an empty password; the session counts as unsigned")
		}
	}
	if weakSession(s) {
		weak = true
		// Anonymous, guest and unsigned sessions have no integrity: a
		// spoofed server can serve them. Without AllowUnsigned they count
		// as refused, so that the credentials provider is asked next.
		if !l.o.AllowUnsigned {
			_ = s.Logoff(ctx)
			return nil, nil, &loginError{stage: "login", err: ErrUnsigned}
		}
	}
	t, err := s.TreeConnect(ctx, l.host, share)
	if err != nil {
		_ = s.Logoff(ctx)
		return nil, nil, &loginError{stage: "share", err: err, weak: weak}
	}
	return s, t, nil
}

// errInsecureGuest reports a user login that the server turned into a
// guest or unsigned session. It is final and does not say the password was
// wrong: the answer is unsigned and can come from anyone on the path.
var errInsecureGuest = fmt.Errorf("%w: the server gave a guest session instead of logging in the user (a spoofed server, or one that maps failed logins to guest, does this)", ErrAuth)

// loginError records where a login failed.
type loginError struct {
	stage string // "login" or "share"
	weak  bool   // the session was anonymous or guest
	err   error
}

func (e *loginError) Error() string { return e.stage + ": " + e.err.Error() }
func (e *loginError) Unwrap() error { return e.err }

// retryable reports whether err means "these credentials are not good
// enough here", so that other credentials might work. For an anonymous or
// guest session a missing share counts too: some servers (TrueNAS among
// them) answer STATUS_BAD_NETWORK_NAME when the user cannot enter the
// share's directory. Encryption that the server or [EncryptOn] asks
// for counts only after such a session, which has no keys: a user session
// that cannot encrypt (a 2.x dialect, no shared cipher) will not encrypt
// with other credentials either. An empty password is the exception: a
// real one gives keys that can encrypt.
func retryable(err error, weak bool) bool {
	if errors.Is(err, session.ErrSigningUnavailable) || errors.Is(err, ErrUnsigned) || errors.Is(err, errEmptyPasswordNoEncrypt) {
		return true
	}
	if weak && (errors.Is(err, session.ErrEncryptionUnavailable) || errors.Is(err, session.ErrEncryptionRequired)) {
		return true
	}
	var le *loginError
	var se *session.StatusError
	if !errors.As(err, &le) || !errors.As(err, &se) {
		return false
	}
	switch {
	case isAuthStatus(se.Status), se.Status == wire.StatusAccessDenied:
		return true
	case se.Status == wire.StatusBadNetworkName:
		return le.stage == "share" && (weak || le.weak)
	}
	return false
}

// final turns the last refusal into the error [Dial] returns: one that
// names the share and matches [io/fs.ErrNotExist] for a share that does not
// exist, one that matches [ErrAuth] for a refusal, and err itself otherwise.
func (l *login) final(err error, share string, anonymous bool) error {
	if errors.Is(err, ErrUnsigned) {
		return fmt.Errorf("%w (share %q)", ErrUnsigned, share)
	}
	var se *session.StatusError
	if errors.As(err, &se) && se.Status == wire.StatusBadNetworkName {
		hint := ""
		if anonymous {
			hint = " (or it refuses anonymous access; pass fs.WithCredentials)"
		}
		return fmt.Errorf("smb: share %q not found%s: %w", share, hint, convert(err))
	}
	if !retryable(err, true) {
		return err
	}
	return fmt.Errorf("%w: share %q: %w", ErrAuth, share, convert(err))
}
