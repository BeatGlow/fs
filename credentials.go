package fs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
)

// Credentials are a user name and secret for one protocol login.
//
// Values are passed by the application at call time and are never stored
// by this module beyond the lifetime of the file system that requested
// them.
type Credentials struct {
	// Username is the account name.
	Username string

	// Password is the secret for Username. For key-based protocols it is
	// the passphrase of the private key, if any.
	Password string

	// Domain is the account domain or workgroup (SMB). Other protocols
	// ignore it.
	Domain string
}

// String returns the credentials with the password redacted, so that
// printing a Credentials with %v or %s does not leak it.
func (c Credentials) String() string {
	return fmt.Sprintf("Credentials{Username: %q, Password: %s, Domain: %q}", c.Username, redacted(c.Password), c.Domain)
}

// GoString implements [fmt.GoStringer] for %#v with the password redacted.
func (c Credentials) GoString() string { return c.String() }

// LogValue implements [slog.LogValuer] with the password redacted.
func (c Credentials) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("username", c.Username),
		slog.String("password", redacted(c.Password)),
		slog.String("domain", c.Domain),
	)
}

func redacted(pw string) string {
	if pw == "" {
		return `""`
	}
	return "[REDACTED]"
}

// CredentialRequest asks for a login for URL.
//
// The request identifies its target by the same URL the opener uses, so the
// application needs no protocol-specific fields: the scheme is the kind, and
// the URL has the host, port, user name and path. SMB-style domains use the
// URL form smb://DOMAIN;user@host/share.
type CredentialRequest struct {
	// URL is what is being opened. It never contains a password (see
	// RequestURL); its scheme names the file system kind.
	URL *url.URL

	// Name is the advertised server name when the file system was opened
	// through discovery. It is empty otherwise.
	Name string

	// Realm is the protection space named by the server during
	// authentication (an HTTP realm) that the URL can't express, or
	// "key:<fingerprint>" when asking for the passphrase of an SSH key. It
	// is empty when the protocol has none.
	Realm string

	// Attempt counts calls for the same host and realm, starting at 1. A
	// value above 1 means the previous answer was rejected.
	Attempt int

	// Addr is the network address ("ip:port") the client is connected to
	// when it asks, or empty when the protocol does not know it. A host
	// name in URL can be answered by any machine on the network; Addr says
	// which one did, so a provider can bind credentials to a known address.
	Addr string

	// Source names the discovery mechanism that announced the server
	// ("mdns", "netbios", "wsd", "ssdp"), or is empty when the URL did not
	// come from discovery. An announcement can come from any machine on the
	// network, so a provider should not hand out credentials for a
	// discovered server it does not already trust.
	Source string
}

// RequestURL returns a copy of u that is safe to hand to application
// callbacks: the password is removed and the user name is kept. The
// fragment is dropped. It returns nil for a nil u.
func RequestURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	c := *u
	c.Fragment, c.RawFragment = "", ""
	c.User = nil
	if u.User != nil && u.User.Username() != "" {
		c.User = url.User(u.User.Username())
	}
	return &c
}

// CredentialsProvider supplies credentials on demand, for example from the
// operating system keychain or by asking the user.
type CredentialsProvider interface {
	// Credentials returns credentials for req. It returns
	// ErrNoCredentials to make the file system fail with an
	// authentication error instead of retrying.
	Credentials(ctx context.Context, req CredentialRequest) (Credentials, error)
}

// CredentialsFunc adapts a function to [CredentialsProvider].
type CredentialsFunc func(ctx context.Context, req CredentialRequest) (Credentials, error)

// Credentials calls f(ctx, req).
func (f CredentialsFunc) Credentials(ctx context.Context, req CredentialRequest) (Credentials, error) {
	return f(ctx, req)
}

// ErrNoCredentials is returned by a [CredentialsProvider] that has nothing
// to offer for a request.
var ErrNoCredentials = errors.New("fs: no credentials")

// StaticCredentials returns a provider that always answers c on the first
// attempt and [ErrNoCredentials] afterwards, so a wrong password fails
// instead of looping.
func StaticCredentials(c Credentials) CredentialsProvider {
	return CredentialsFunc(func(_ context.Context, req CredentialRequest) (Credentials, error) {
		if req.Attempt > 1 {
			return Credentials{}, ErrNoCredentials
		}
		return c, nil
	})
}
