package fs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// CredentialRequest describes which credentials a file system needs.
type CredentialRequest struct {
	// Kind is the file system kind asking, for example "webdav" or "smb".
	Kind string

	// Host is the server host name and port, as in the URL.
	Host string

	// Realm is the protection space named by the server (an HTTP realm,
	// for example). It is empty when the protocol has none.
	Realm string

	// Username is the user name from the URL, if any, as a hint.
	Username string

	// Attempt counts calls for the same Host and Realm, starting at 1. A
	// value above 1 means the previous credentials were rejected.
	Attempt int
}

// CredentialsProvider supplies credentials on demand, for example from the
// operating system keychain or by asking the user.
type CredentialsProvider interface {
	// Credentials returns credentials for req. It returns
	// ErrNoCredentials to make the file system fail with an
	// authentication error instead of retrying.
	Credentials(ctx context.Context, req CredentialRequest) (Credentials, error)
}

// CredentialsFunc adapts a function to CredentialsProvider.
type CredentialsFunc func(ctx context.Context, req CredentialRequest) (Credentials, error)

// Credentials calls f(ctx, req).
func (f CredentialsFunc) Credentials(ctx context.Context, req CredentialRequest) (Credentials, error) {
	return f(ctx, req)
}

// ErrNoCredentials is returned by a CredentialsProvider that has nothing
// to offer for a request.
var ErrNoCredentials = errors.New("fs: no credentials")

// StaticCredentials returns a provider that always answers c on the first
// attempt and ErrNoCredentials afterwards, so a wrong password fails
// instead of looping.
func StaticCredentials(c Credentials) CredentialsProvider {
	return CredentialsFunc(func(_ context.Context, req CredentialRequest) (Credentials, error) {
		if req.Attempt > 1 {
			return Credentials{}, ErrNoCredentials
		}
		return c, nil
	})
}
