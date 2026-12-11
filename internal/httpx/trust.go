package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/errx"
)

// Trust describes what may be accepted when the server's certificate fails
// normal verification. The order is: normal verification (the roots of the
// TLS configuration or the system roots, and the server name), then Pins,
// then Provider, then failure. A failure matches [fs.ErrUntrusted] and keeps
// the verification error, so [errors.As] still finds the [x509] error behind it.
type Trust struct {
	// URL is the URL being opened, passed to Provider in fs.TrustRequest.URL
	// without a password.
	URL *url.URL

	// Name is the advertised server name, or "".
	Name string

	// Pins are fingerprints ([fs.Fingerprint] form) of leaf certificates to
	// accept regardless of chain and name.
	Pins []string

	// Provider decides on other certificates. Nil declines.
	Provider fs.TrustProvider

	mu       sync.Mutex
	accepted map[string]bool // host and fingerprint accepted by Provider, for this client
}

// NewTrust returns the [Trust] for a file system opened with cfg at u, and the
// root pool to verify against (nil: system roots). The trust provider is the
// credentials helper if it implements [fs.TrustProvider]; pins come from
// [fs.TrustFingerprints]. It returns a nil [*Trust] when there is neither.
func NewTrust(cfg *fs.OpenConfig, u *url.URL, name string) (*Trust, *x509.CertPool) {
	prov, _ := cfg.Credentials.(fs.TrustProvider)
	pins := cfg.TrustedFingerprints()
	if prov == nil && len(pins) == 0 {
		return nil, cfg.RootCAs()
	}
	return &Trust{URL: fs.RequestURL(u), Name: name, Pins: pins, Provider: prov}, cfg.RootCAs()
}

// Install makes tlsCfg verify through t. It does nothing when t is nil, or
// tlsCfg already skips verification or has a VerifyConnection of its own. tlsCfg must be a private copy.
func (t *Trust) Install(tlsCfg *tls.Config) {
	if t == nil || tlsCfg.InsecureSkipVerify || tlsCfg.VerifyConnection != nil {
		return
	}
	roots := tlsCfg.RootCAs // nil means the system roots
	t.accepted = map[string]bool{}
	// Verification moves into VerifyConnection, which runs the full normal
	// check first, so nothing is weakened: the handshake only skips the
	// built-in check that VerifyConnection replaces.
	tlsCfg.InsecureSkipVerify = true //nolint:gosec // VerifyConnection verifies the chain and name itself
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		return t.verify(cs, roots)
	}
}

func (t *Trust) verify(cs tls.ConnectionState, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errx.New("httpx: server presented no certificate", fs.ErrUntrusted)
	}
	leaf := cs.PeerCertificates[0]
	host, herr := t.verifyHost(cs)
	opts := x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	var verr error
	if herr != nil {
		verr = herr
	} else {
		_, verr = leaf.Verify(opts)
	}
	if verr == nil {
		return nil
	}
	fp := fs.Fingerprint(leaf.Raw)
	if slices.Contains(t.Pins, fp) {
		return nil
	}
	key := t.acceptKey(cs, fp)
	t.mu.Lock()
	ok := t.accepted[key]
	t.mu.Unlock()
	if ok {
		return nil
	}
	if t.Provider == nil {
		return errx.Wrap(verr, fs.ErrUntrusted)
	}
	chain := make([][]byte, len(cs.PeerCertificates))
	for i, c := range cs.PeerCertificates {
		chain[i] = c.Raw
	}
	// There is no context in a handshake. The transport's TLS handshake
	// timeout bounds how long the provider can take.
	ok, err := t.Provider.Trust(context.Background(), fs.TrustRequest{
		URL:         fs.RequestURL(t.URL),
		Name:        t.Name,
		Type:        "x509",
		Raw:         leaf.Raw,
		Chain:       chain,
		Fingerprint: fp,
		Reason:      reason(verr),
	})
	if err != nil {
		return errx.Wrap(fmt.Errorf("httpx: trust decision: %w", err), fs.ErrUntrusted)
	}
	if !ok {
		return errx.Wrap(verr, fs.ErrUntrusted)
	}
	t.mu.Lock()
	t.accepted[key] = true
	t.mu.Unlock()
	return nil
}

// acceptKey keys the accepted cache by the host name being verified and the
// fingerprint, so accepting a certificate for one host does not accept it
// for another.
func (t *Trust) acceptKey(cs tls.ConnectionState, fp string) string {
	host := cs.ServerName
	if host == "" && t.URL != nil {
		host = t.URL.Hostname()
	}
	return strings.ToLower(host) + "\x00" + fp
}

// verifyHost returns the name the certificate must be valid for. For a DNS
// name that is the SNI, which Go sets from the dialed host. Go sends no SNI
// for an IP literal, and x509 skips the name check for an empty DNSName, so
// the IP literal of the URL being opened is used instead (x509 matches an IP
// string against the IP SANs). With neither it returns an error, so the
// certificate is not accepted without a name check and falls through to the
// pins and the provider.
func (t *Trust) verifyHost(cs tls.ConnectionState) (string, error) {
	if cs.ServerName != "" {
		return cs.ServerName, nil
	}
	if t.URL != nil {
		if h := t.URL.Hostname(); net.ParseIP(h) != nil {
			return h, nil
		}
	}
	return "", errors.New("httpx: cannot determine the host name to verify the server certificate against")
}

// reason names a verification failure for fs.TrustRequest.Reason.
func reason(err error) string {
	var (
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		inval   x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &unknown):
		return "unknown authority"
	case errors.As(err, &host):
		return "name mismatch"
	case errors.As(err, &inval) && inval.Reason == x509.Expired:
		return "certificate expired or not yet valid"
	}
	return "certificate verification failed"
}
