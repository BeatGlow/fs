package session

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
)

const (
	maxAttempts = 3       // how many answers one method may ask for.
	maxKeyFile  = 1 << 20 // the largest private key file read.
)

// auth holds what the authentication callbacks share during one connect.
type auth struct {
	cfg *Config
	ctx context.Context //nolint:containedctx // lives for one connect; the ssh callbacks take no context

	mu       sync.Mutex
	attempts int                   // password answers asked for
	pending  *fs.CredentialRequest // provider answer sent, no verdict yet
	skipped  []string              // keys and agents that could not be used
	agent    net.Conn              // closed by close
}

// methods returns the authentication methods in order of preference. The
// agent connection, if any, stays open until auth.close.
func (a *auth) methods(withInteractive bool) []ssh.AuthMethod {
	var ms []ssh.AuthMethod
	if m := a.agentMethod(); m != nil {
		ms = append(ms, m)
	}
	if len(a.cfg.IdentityFiles) > 0 || a.cfg.Keys != nil {
		ms = append(ms, ssh.PublicKeysCallback(a.keySigners))
	}
	if a.cfg.Creds != nil || a.cfg.Password != "" {
		ms = append(ms, ssh.RetryableAuthMethod(ssh.PasswordCallback(a.password), maxAttempts))
		if withInteractive {
			ms = append(ms, ssh.RetryableAuthMethod(ssh.KeyboardInteractive(a.interactive), 1))
		}
	}
	return ms
}

// skippedText joins the notes of what could not be used, for error messages.
func (a *auth) skippedText() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Join(a.skipped, "; ")
}

func (a *auth) close() {
	if a.agent != nil {
		_ = a.agent.Close()
	}
}

// agentMethod returns the method that offers the agent's keys, or nil when
// the agent was not asked for or cannot be reached. An agent that was asked
// for and is unreachable is noted for the final error message and does not
// stop the other methods.
func (a *auth) agentMethod() ssh.AuthMethod {
	c := a.cfg
	if !c.Agent {
		return nil
	}
	skip := func(err error) {
		c.Logger.Debug(a.ctx, "sftp ssh-agent not reachable", slog.Any(logx.KeyErr, err))
		a.mu.Lock()
		a.skipped = append(a.skipped, fmt.Sprintf("ssh-agent: %v", err))
		a.mu.Unlock()
	}
	if c.AgentSock == "" {
		skip(errors.New("SSH_AUTH_SOCK is not set"))
		return nil
	}
	var d net.Dialer
	conn, err := d.DialContext(a.ctx, "unix", c.AgentSock)
	if err != nil {
		skip(err)
		return nil
	}
	a.agent = conn
	return ssh.PublicKeysCallback(agent.NewClient(conn).Signers)
}

// request builds the credentials request for an attempt.
func (a *auth) request(realm string, attempt int) fs.CredentialRequest {
	kind := a.cfg.Kind
	if kind == "" {
		kind = "sftp"
	}
	u := &url.URL{Scheme: kind, Host: a.cfg.host()}
	if a.cfg.User != "" {
		u.User = url.User(a.cfg.User)
	}
	return fs.CredentialRequest{URL: fs.RequestURL(u), Realm: realm, Attempt: attempt}
}

// report tells the credentials provider, when it is a [fs.CredentialObserver],
// whether the server accepted the answer it gave for req.
func (a *auth) report(req fs.CredentialRequest, accepted bool) {
	if o, ok := a.cfg.Creds.(fs.CredentialObserver); ok {
		o.CredentialResult(a.ctx, req, accepted)
	}
}

// settle gives the verdict on the provider's password that was sent last, if
// there is one. The ssh callbacks learn the outcome of an attempt only
// indirectly: the next password request means the server rejected the last
// one, and a finished handshake means it accepted it.
func (a *auth) settle(accepted bool) {
	a.mu.Lock()
	req := a.pending
	a.pending = nil
	a.mu.Unlock()
	if req != nil {
		a.report(*req, accepted)
	}
}

// password returns the password for the next attempt.
func (a *auth) password() (string, error) {
	// The server asks again, so it rejected the last answer.
	a.settle(false)
	a.mu.Lock()
	a.attempts++
	attempt := a.attempts
	a.mu.Unlock()
	if attempt > maxAttempts {
		return "", fmt.Errorf("%w: too many password attempts", ErrAuth)
	}
	if a.cfg.Creds != nil {
		req := a.request("", attempt)
		cr, err := a.cfg.Creds.Credentials(a.ctx, req)
		if errors.Is(err, fs.ErrNoCredentials) && attempt == 1 && a.cfg.Password != "" {
			// A helper that only supplies keys or trust still lets the
			// password of the URL through.
			return a.cfg.Password, nil
		}
		if err != nil {
			return "", credErr(err)
		}
		a.mu.Lock()
		a.pending = &req
		a.mu.Unlock()
		return cr.Password, nil
	}
	if attempt > 1 {
		return "", fmt.Errorf("%w: the password was rejected", ErrAuth)
	}
	return a.cfg.Password, nil
}

func credErr(err error) error {
	if errors.Is(err, fs.ErrNoCredentials) {
		return fmt.Errorf("%w: no credentials: %w", ErrAuth, err)
	}
	return fmt.Errorf("sftp: credentials: %w", err)
}

// interactive answers a keyboard-interactive challenge with the password only
// when it has exactly one prompt that is not echoed, which is a password
// prompt. A server with several hidden prompts (a second factor, a one-time
// code) gets empty answers, so the password does not go into a prompt that
// asks for something else.
func (a *auth) interactive(_, _ string, questions []string, echos []bool) ([]string, error) {
	// Keyboard-interactive runs only after the password method gave up, so
	// the last password answer was rejected.
	a.settle(false)
	if len(questions) == 0 {
		return nil, nil
	}
	hidden := -1
	for i := range questions {
		if i >= len(echos) || echos[i] {
			continue
		}
		if hidden >= 0 {
			return make([]string, len(questions)), nil
		}
		hidden = i
	}
	answers := make([]string, len(questions))
	if hidden < 0 {
		return answers, nil
	}
	pw, err := a.password()
	if err != nil {
		return nil, err
	}
	answers[hidden] = pw
	return answers, nil
}

// keySigners returns the keys of the key provider, then those of the key
// files. A key that cannot be used is skipped and noted for the final error
// message, so the other methods still get a turn.
func (a *auth) keySigners() ([]ssh.Signer, error) {
	var out []ssh.Signer
	skip := func(label string, err error) {
		a.cfg.Logger.Debug(a.ctx, "sftp key skipped", slog.String("key", label), slog.Any(logx.KeyErr, err))
		a.mu.Lock()
		a.skipped = append(a.skipped, fmt.Sprintf("key %s: %v", label, err))
		a.mu.Unlock()
	}
	if a.cfg.Keys != nil {
		keys, err := a.cfg.Keys.Keys(a.ctx, a.cfg.requestURL())
		if err != nil {
			skip("from the key provider", err)
		}
		for i, k := range keys {
			label := "from the key provider #" + strconv.Itoa(i+1)
			var s ssh.Signer
			switch {
			case k.Signer != nil:
				s, err = ssh.NewSignerFromSigner(k.Signer)
			case len(k.PEM) > 0:
				s, err = a.parseKey(k.PEM, label)
			default:
				err = errors.New("empty key")
			}
			if err != nil {
				skip(label, err)
				continue
			}
			out = append(out, s)
		}
	}
	for _, name := range a.cfg.IdentityFiles {
		s, err := a.loadKey(name)
		if err != nil {
			skip(name, err)
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (a *auth) loadKey(name string) (ssh.Signer, error) {
	f, err := os.Open(name) //nolint:gosec // the path is the caller's configuration
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	pem, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	return a.parseKey(pem, name)
}

// parseKey parses a private key. For an encrypted one it asks the
// credentials provider for the passphrase, with the realm
// "key:<fingerprint>" (the fingerprint of the public key when the format
// stores it in the clear, else the label).
func (a *auth) parseKey(pem []byte, label string) (ssh.Signer, error) {
	if len(pem) > maxKeyFile {
		return nil, errors.New("key too large")
	}
	s, err := ssh.ParsePrivateKey(pem)
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return s, err
	}
	if a.cfg.Creds == nil {
		return nil, errors.New("key is encrypted and there is no credentials provider")
	}
	realm := "key:" + label
	if missing.PublicKey != nil {
		realm = "key:" + ssh.FingerprintSHA256(missing.PublicKey)
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req := a.request(realm, attempt)
		cr, err := a.cfg.Creds.Credentials(a.ctx, req)
		if err != nil {
			return nil, credErr(err)
		}
		s, err := ssh.ParsePrivateKeyWithPassphrase(pem, []byte(cr.Password))
		if err == nil {
			a.report(req, true)
			return s, nil
		}
		if !errors.Is(err, x509.IncorrectPasswordError) && !strings.Contains(err.Error(), "decryption password incorrect") {
			return nil, err
		}
		a.report(req, false)
	}
	return nil, errors.New("wrong passphrase")
}
