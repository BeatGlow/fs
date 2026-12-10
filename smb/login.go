package smb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync/atomic"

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

// login runs the authentication policy for one share:
// anonymous first when the URL names no user, the credentials provider
// when the server refuses, at most maxAttempts tries, and the credentials
// that worked kept for the life of the FS.
type login struct {
	o    *Options
	u    *url.URL // the URL being opened, for credential requests
	host string
	log  logx.Logger

	// accepted are the credentials of the current session, once a user
	// login succeeded. A reconnect logs in with them again.
	accepted atomic.Pointer[ntlm.Credentials]
}

// connect logs in on conn and connects to share.
func (l *login) connect(ctx context.Context, conn *session.Conn, share string) (*session.Session, *session.Tree, error) {
	if l.o.User == "" {
		s, t, err := l.try(ctx, conn, ntlm.NewAnonymous(l.o.ClientName), true, share)
		if err == nil {
			return s, t, nil
		}
		if !retryable(err, true) {
			return nil, nil, l.final(err, share, false)
		}
		if l.o.creds == nil {
			return nil, nil, l.final(err, share, true)
		}
		return l.users(ctx, conn, share, err)
	}
	return l.users(ctx, conn, share, nil)
}

// relogin logs in on conn after a reconnect, as the FS was logged in
// before: with the credentials that were accepted, or anonymously when
// none were. It never asks the credentials provider, so a lost connection
// cannot turn into a password prompt, and a refusal is final.
func (l *login) relogin(ctx context.Context, conn *session.Conn, share string) (*session.Session, *session.Tree, error) {
	if c := l.accepted.Load(); c != nil {
		guest := strings.EqualFold(c.User, guestUser) && c.Password == ""
		s, t, err := l.try(ctx, conn, ntlm.NewClient(*c, l.o.ClientName, l.spn()), guest, share)
		if err != nil {
			return nil, nil, l.final(err, share, false)
		}
		return s, t, nil
	}
	s, t, err := l.try(ctx, conn, ntlm.NewAnonymous(l.o.ClientName), true, share)
	if err != nil {
		return nil, nil, l.final(err, share, true)
	}
	return s, t, nil
}

// upgrade replaces a refused anonymous or guest session: it logs in with
// credentials from the provider on conn and connects to share. refused
// is the error of the weak session. Without a provider, or when the URL
// named a user (whose login is already in use), it returns refused
// converted as connect would.
func (l *login) upgrade(ctx context.Context, conn *session.Conn, share string, refused error) (*session.Session, *session.Tree, error) {
	if l.o.creds == nil || l.o.User != "" || !retryable(refused, true) {
		return nil, nil, l.final(refused, share, l.o.creds == nil)
	}
	return l.users(ctx, conn, share, refused)
}

// users runs the credentials loop for share. lastErr is the refusal that
// led here, if any.
func (l *login) users(ctx context.Context, conn *session.Conn, share string, lastErr error) (*session.Session, *session.Tree, error) {
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		c, err := l.credentials(ctx, attempt)
		if errors.Is(err, fs.ErrNoCredentials) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		guest := strings.EqualFold(c.User, guestUser) && c.Password == ""
		s, t, err := l.try(ctx, conn, ntlm.NewClient(c, l.o.ClientName, l.spn()), guest, share)
		if err == nil {
			l.accepted.Store(&c)
			return s, t, nil
		}
		if !retryable(err, guest) {
			return nil, nil, l.final(err, share, false)
		}
		lastErr = err
		l.log.Debug(ctx, "smb login refused", slog.Int("attempt", attempt), slog.Any(logx.KeyErr, err))
		if l.o.creds == nil {
			break
		}
	}
	if lastErr == nil {
		return nil, nil, fmt.Errorf("%w: no credentials for %s", ErrAuth, l.host)
	}
	return nil, nil, l.final(lastErr, share, false)
}

// credentials returns the credentials for one attempt: from the provider
// when there is one, otherwise from the URL and options (first attempt
// only).
func (l *login) credentials(ctx context.Context, attempt int) (ntlm.Credentials, error) {
	c := ntlm.Credentials{User: l.o.User, Domain: l.o.Domain, Password: l.o.password}
	if l.o.creds == nil {
		switch {
		case attempt > 1 || c.User == "":
			return c, fs.ErrNoCredentials
		case !l.o.hasPassword && !strings.EqualFold(c.User, guestUser):
			return c, fmt.Errorf("%w: no password for %q (pass fs.WithCredentials)", ErrAuth, c.User)
		}
		return c, nil
	}
	ru := fs.RequestURL(l.u)
	got, err := l.o.creds.Credentials(ctx, fs.CredentialRequest{URL: ru, Attempt: attempt})
	if err != nil {
		return c, err
	}
	if got.Username != "" {
		c.User = got.Username
	}
	if got.Domain != "" {
		c.Domain = got.Domain
	}
	c.Password = got.Password
	if c.User == "" {
		return c, fmt.Errorf("%w: the credentials provider gave no user name", ErrAuth)
	}
	return c, nil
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
// for which a missing share may only mean "not for you".
func (l *login) try(ctx context.Context, conn *session.Conn, mech spnego.Mechanism, weak bool, share string) (*session.Session, *session.Tree, error) {
	s, err := conn.SessionSetup(ctx, mech)
	if err != nil {
		return nil, nil, &loginError{stage: "login", err: err}
	}
	// A login with a user name must give a signed user session. A server
	// that maps it to guest (Samba's "map to guest = bad password") would
	// otherwise hand out an unsigned session for the wrong account, which
	// is what Windows calls an insecure guest logon. The guest flag of an
	// unsigned response can be forged, so refusing here, and asking the
	// provider again, is all an attacker can get from it.
	if !weak && !s.Signed() {
		_ = s.Logoff(ctx)
		return nil, nil, &loginError{stage: "login", err: errInsecureGuest}
	}
	if s.IsGuest() || s.IsAnonymous() || !s.Signed() {
		weak = true
	}
	t, err := s.TreeConnect(ctx, l.host, share)
	if err != nil {
		_ = s.Logoff(ctx)
		return nil, nil, &loginError{stage: "share", err: err, weak: weak}
	}
	return s, t, nil
}

// errInsecureGuest reports a user login that the server turned into a
// guest or unsigned session.
var errInsecureGuest = fmt.Errorf("%w: the server gave a guest session instead of the user", ErrAuth)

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
// share's directory. Encryption that the server or EncryptOn asks
// for counts only after such a session, which has no keys: a user session
// that cannot encrypt (a 2.x dialect, no shared cipher) will not encrypt
// with other credentials either.
func retryable(err error, weak bool) bool {
	if errors.Is(err, session.ErrSigningUnavailable) || errors.Is(err, errInsecureGuest) {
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

// final turns the last refusal into the error Dial returns: one that
// names the share and matches io/fs.ErrNotExist for a share that does not
// exist, one that matches ErrAuth for a refusal, and err itself otherwise.
func (l *login) final(err error, share string, anonymous bool) error {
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
