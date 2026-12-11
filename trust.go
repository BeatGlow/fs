package fs

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
)

// TrustRequest asks whether to trust a server key or certificate that normal
// verification did not accept.
type TrustRequest struct {
	// URL is what is being opened, without a password.
	URL *url.URL

	// Name is the advertised server name when opened through discovery.
	Name string

	// Type is the key type ("ssh-ed25519", "ecdsa-sha2-nistp256", ...) or
	// "x509" for a TLS certificate.
	Type string

	// Raw is the SSH public key in wire format, or the DER of the TLS leaf
	// certificate. A provider can store exactly what it accepted, and a UI
	// can parse the DER with [crypto/x509].
	Raw []byte

	// Chain is the DER of the certificate chain the server presented, leaf
	// first. TLS only.
	Chain [][]byte

	// Fingerprint is Fingerprint(Raw).
	Fingerprint string

	// Changed reports that a known key or pin for this host differs from
	// Raw, which can mean an attack. Applications must show it prominently.
	Changed bool

	// Reason says why normal verification failed, for example "unknown host
	// key", "unknown authority" or "name mismatch".
	Reason string
}

// TrustProvider is an optional interface of the credentials helper. It is
// asked only when normal verification fails; the library never asks because
// of data in a URL, and WithInsecure options bypass it.
type TrustProvider interface {
	// Trust returns true to accept the key or certificate for the lifetime
	// of this file system. The library keeps no record of the decision;
	// applications persist what they accept (see [NewPinStore]).
	Trust(ctx context.Context, req TrustRequest) (bool, error)
}

// TrustEntry is one stored trust decision.
type TrustEntry struct {
	// ID is opaque and stable while the store is unchanged.
	ID string

	// Host is the host or [host]:port the entry applies to. It is empty
	// when the store hashes host names.
	Host string

	// Type is the key type or "x509".
	Type string

	// Fingerprint is the SHA256 fingerprint in the form Fingerprint returns.
	Fingerprint string
}

// ManagedTrustProvider is a [TrustProvider] backed by a store the application
// can inspect and edit, for example for a "Trusted servers" settings screen.
type ManagedTrustProvider interface {
	TrustProvider

	// TrustEntries lists the stored entries in store order.
	TrustEntries(ctx context.Context) ([]TrustEntry, error)

	// RemoveTrust deletes the entry with the given ID. An unknown ID
	// returns an error wrapping [ErrNotExist]. The next connection to that
	// host asks again.
	RemoveTrust(ctx context.Context, id string) error
}

// Fingerprint returns the SHA-256 fingerprint of raw as ssh-keygen -l prints
// it: "SHA256:" and the unpadded standard base64 of the digest.
func Fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// NormalizeFingerprint returns f in the form [Fingerprint] produces, accepting
// a missing "SHA256:" prefix and trailing base64 padding, and reports
// whether f looked like a SHA-256 fingerprint.
func NormalizeFingerprint(f string) (string, bool) {
	f = strings.TrimSpace(f)
	f = strings.TrimPrefix(f, "SHA256:")
	f = strings.TrimRight(f, "=")
	b, err := base64.RawStdEncoding.DecodeString(f)
	if err != nil || len(b) != sha256.Size {
		return "", false
	}
	return "SHA256:" + f, true
}

// TrustFingerprints returns an option that pins server keys and certificates
// by fingerprint (the form [Fingerprint] returns). A TLS leaf certificate or
// SSH host key with one of these fingerprints is accepted regardless of chain
// and host name, after normal verification fails. The pins are in memory,
// apply to every host of the file system and are not managed; for stored,
// per-host pins use [NewPinStore]. A fingerprint that is not valid SHA-256
// base64 is ignored, so it never matches.
func TrustFingerprints(fingerprints ...string) OpenOption {
	var pins []string
	for _, f := range fingerprints {
		if n, ok := NormalizeFingerprint(f); ok {
			pins = append(pins, n)
		}
	}
	return openOptionFunc(func(c *OpenConfig) { c.pins = append(c.pins, pins...) })
}

// TrustedFingerprints returns the fingerprints pinned with [TrustFingerprints].
// Protocols call it when normal verification fails.
func (c *OpenConfig) TrustedFingerprints() []string { return slices.Clone(c.pins) }
