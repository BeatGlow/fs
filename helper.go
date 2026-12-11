package fs

import (
	"context"
	"crypto"
	"net/url"
)

// Key is a private key to offer to a server. Set Signer for a ready key, or
// PEM for the contents of a private key file, encrypted or not. The
// passphrase of an encrypted PEM key is requested through the credentials
// helper with a [CredentialRequest] whose Realm is "key:<fingerprint>".
type Key struct {
	// Signer is a ready signer.
	Signer crypto.Signer

	// PEM is a private key file in PEM or OpenSSH format.
	PEM []byte
}

// KeyProvider is an optional interface of the credentials helper (the value
// given to [WithCredentials]). Protocols that log in with keys (SFTP) find it
// by type assertion.
type KeyProvider interface {
	// Keys returns the keys to offer for u, in order. u carries no password.
	Keys(ctx context.Context, u *url.URL) ([]Key, error)
}

// KeysFunc adapts a function to [KeyProvider].
type KeysFunc func(ctx context.Context, u *url.URL) ([]Key, error)

// Keys calls f(ctx, u).
func (f KeysFunc) Keys(ctx context.Context, u *url.URL) ([]Key, error) { return f(ctx, u) }

// StaticKeys returns a [KeyProvider] that offers keys for every URL.
func StaticKeys(keys ...Key) KeyProvider {
	keys = append([]Key(nil), keys...)
	return KeysFunc(func(context.Context, *url.URL) ([]Key, error) {
		return append([]Key(nil), keys...), nil
	})
}

// TrustFunc adapts a function to [TrustProvider].
type TrustFunc func(ctx context.Context, req TrustRequest) (bool, error)

// Trust calls f(ctx, req).
func (f TrustFunc) Trust(ctx context.Context, req TrustRequest) (bool, error) { return f(ctx, req) }

// Helper collects closures for the parts of the credentials helper an
// application supports. Nil fields are not offered. Turn it into the value
// for [WithCredentials] with [NewHelper].
type Helper struct {
	// Credentials answers login requests. Nil answers [ErrNoCredentials].
	Credentials func(ctx context.Context, req CredentialRequest) (Credentials, error)

	// Keys returns private keys. Nil means the helper is not a [KeyProvider].
	Keys func(ctx context.Context, u *url.URL) ([]Key, error)

	// Trust decides on unverified keys and certificates. Nil means the
	// helper is not a [TrustProvider].
	Trust func(ctx context.Context, req TrustRequest) (bool, error)
}

// Combinations of the optional interfaces. Each embeds only what it serves,
// so a type assertion on the result of [NewHelper] matches the closures given.
type (
	helperKeys struct {
		CredentialsFunc
		KeysFunc
	}
	helperTrust struct {
		CredentialsFunc
		TrustFunc
	}
	helperAll struct {
		CredentialsFunc
		KeysFunc
		TrustFunc
	}
)

// NewHelper returns a [CredentialsProvider] built from h. It also implements
// KeyProvider if h.Keys is set and [TrustProvider] if h.Trust is set, and
// nothing else, so protocols that look for those interfaces see exactly what
// the application supports.
func NewHelper(h Helper) CredentialsProvider {
	creds := CredentialsFunc(h.Credentials)
	if h.Credentials == nil {
		creds = func(context.Context, CredentialRequest) (Credentials, error) {
			return Credentials{}, ErrNoCredentials
		}
	}
	switch {
	case h.Keys != nil && h.Trust != nil:
		return helperAll{creds, h.Keys, h.Trust}
	case h.Keys != nil:
		return helperKeys{creds, h.Keys}
	case h.Trust != nil:
		return helperTrust{creds, h.Trust}
	}
	return creds
}
