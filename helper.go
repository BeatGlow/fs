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

// CredentialObserver is an optional interface of the credentials helper (the
// value given to [WithCredentials]). Protocols find it by type assertion and
// call CredentialResult once for each answer the helper's Credentials method
// gave, after the server accepted or rejected it. A keychain can use it to
// save a password only once it worked, or to forget one that stopped working.
//
// A key passphrase (Realm "key:<fingerprint>") never reaches the server, so
// its result says whether it decrypted the key.
//
// It is not called for a password in the URL, for an answer the protocol
// never sent (an error, or [ErrNoCredentials]), or when the login failed for
// another reason, such as a lost connection.
type CredentialObserver interface {
	// CredentialResult reports whether the server accepted the answer to
	// req. req is the request that answer was given for; it carries no
	// secret. It must not block for long: it runs inside the login.
	CredentialResult(ctx context.Context, req CredentialRequest, accepted bool)
}

// CredentialResultFunc adapts a function to [CredentialObserver].
type CredentialResultFunc func(ctx context.Context, req CredentialRequest, accepted bool)

// CredentialResult calls f(ctx, req, accepted).
func (f CredentialResultFunc) CredentialResult(ctx context.Context, req CredentialRequest, accepted bool) {
	f(ctx, req, accepted)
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

	// Result is told whether the server accepted each answer of
	// Credentials. Nil means the helper is not a [CredentialObserver].
	Result func(ctx context.Context, req CredentialRequest, accepted bool)
}

// Combinations of the optional interfaces. Each embeds only what it serves,
// so a type assertion on the result of [NewHelper] matches the closures given.
// There is one type per non-empty subset of {Keys, Trust, Result}; a fourth
// optional interface would double that to 15, and should instead move the
// choice into the protocols (an "offers" method checked next to the type
// assertion).
type (
	helperK struct {
		CredentialsFunc
		KeysFunc
	}
	helperT struct {
		CredentialsFunc
		TrustFunc
	}
	helperR struct {
		CredentialsFunc
		CredentialResultFunc
	}
	helperKT struct {
		CredentialsFunc
		KeysFunc
		TrustFunc
	}
	helperKR struct {
		CredentialsFunc
		KeysFunc
		CredentialResultFunc
	}
	helperTR struct {
		CredentialsFunc
		TrustFunc
		CredentialResultFunc
	}
	helperKTR struct {
		CredentialsFunc
		KeysFunc
		TrustFunc
		CredentialResultFunc
	}
)

// NewHelper returns a [CredentialsProvider] built from h. It also implements
// [KeyProvider] if h.Keys is set, [TrustProvider] if h.Trust is set and
// [CredentialObserver] if h.Result is set, and nothing else, so protocols
// that look for those interfaces see exactly what the application supports.
func NewHelper(h Helper) CredentialsProvider {
	creds := CredentialsFunc(h.Credentials)
	if h.Credentials == nil {
		creds = func(context.Context, CredentialRequest) (Credentials, error) {
			return Credentials{}, ErrNoCredentials
		}
	}
	k, t, r := KeysFunc(h.Keys), TrustFunc(h.Trust), CredentialResultFunc(h.Result)
	switch {
	case k != nil && t != nil && r != nil:
		return helperKTR{creds, k, t, r}
	case k != nil && t != nil:
		return helperKT{creds, k, t}
	case k != nil && r != nil:
		return helperKR{creds, k, r}
	case t != nil && r != nil:
		return helperTR{creds, t, r}
	case k != nil:
		return helperK{creds, k}
	case t != nil:
		return helperT{creds, t}
	case r != nil:
		return helperR{creds, r}
	}
	return creds
}
