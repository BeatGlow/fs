package fs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/BeatGlow/fs/internal/errx"
)

type timeoutError struct{ timeout bool }

func (e timeoutError) Error() string { return "timeout?" }
func (e timeoutError) Timeout() bool { return e.timeout }

// TestClassify covers the generic errors and the order of the checks. The
// protocol packages' own errors are covered by TestClassifyProtocolErrors in
// errors_test.go.
func TestClassify(t *testing.T) {
	t.Parallel()
	opErr := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	tests := []struct {
		name string
		err  error
		want Class
	}{
		{"nil", nil, ClassOther},
		{"plain", errors.New("boom"), ClassOther},
		{"EOF", io.EOF, ClassOther},
		{"canceled", context.Canceled, ClassOther},
		{"canceled over a refused dial", fmt.Errorf("%w: %w", context.Canceled, opErr(syscall.ECONNREFUSED)), ClassOther},
		{"server changed", ErrServerChanged, ClassServerChanged},
		{"server changed over auth", fmt.Errorf("%w: %w", ErrServerChanged, ErrAuth), ClassServerChanged},
		{"untrusted", ErrUntrusted, ClassTrust},
		{"tls verification", &tls.CertificateVerificationError{Err: errors.New("x")}, ClassTrust},
		{"x509 unknown authority", x509.UnknownAuthorityError{}, ClassTrust},
		{"x509 hostname", x509.HostnameError{Host: "h"}, ClassTrust},
		{"x509 invalid", x509.CertificateInvalidError{Reason: x509.Expired}, ClassTrust},
		{"trust over reset", fmt.Errorf("%w: %w", ErrUntrusted, opErr(syscall.ECONNRESET)), ClassTrust},
		{"auth", ErrAuth, ClassAuth},
		{"no credentials", fmt.Errorf("smb: no credentials for nas: %w", ErrNoCredentials), ClassAuth},
		{"auth over permission", fmt.Errorf("%w: %w", ErrAuth, ErrPermission), ClassAuth},
		{"unsupported", fmt.Errorf("no SMB3 encryption: %w", errors.ErrUnsupported), ClassUnsupported},
		{"permission", ErrPermission, ClassPermission},
		{"path permission", &PathError{Op: "open", Path: "x", Err: ErrPermission}, ClassPermission},
		{"not exist", &PathError{Op: "open", Path: "x", Err: ErrNotExist}, ClassNotFound},
		{"deadline", context.DeadlineExceeded, ClassTimeout},
		{"os deadline", os.ErrDeadlineExceeded, ClassTimeout},
		{"timeout method", timeoutError{true}, ClassTimeout},
		{"timeout method false", timeoutError{false}, ClassOther},
		{"dns timeout", &net.DNSError{Err: "i/o timeout", IsTimeout: true}, ClassTimeout},
		{"dns not found", &net.DNSError{Err: "no such host", IsNotFound: true}, ClassUnreachable},
		{"refused", opErr(syscall.ECONNREFUSED), ClassUnreachable},
		{"reset", syscall.ECONNRESET, ClassUnreachable},
		{"no route", opErr(syscall.EHOSTUNREACH), ClassUnreachable},
		{"net unreachable", opErr(syscall.ENETUNREACH), ClassUnreachable},
		{"broken pipe", syscall.EPIPE, ClassUnreachable},
		{"net closed", net.ErrClosed, ClassUnreachable},
		{"conn lost", errx.New("x: connection lost", errx.ErrConnLost), ClassUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Classify(tt.err); got != tt.want {
				t.Errorf("Classify(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestClassString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		c    Class
		want string
	}{
		{ClassOther, "other"},
		{ClassAuth, "auth"},
		{ClassPermission, "permission"},
		{ClassNotFound, "not-found"},
		{ClassUnreachable, "unreachable"},
		{ClassTimeout, "timeout"},
		{ClassTrust, "trust"},
		{ClassUnsupported, "unsupported"},
		{ClassServerChanged, "server-changed"},
		{Class(-1), "Class(-1)"},
		{Class(99), "Class(99)"},
	}
	for _, tt := range tests {
		if got := tt.c.String(); got != tt.want {
			t.Errorf("Class(%d).String() = %q, want %q", int(tt.c), got, tt.want)
		}
	}
}
