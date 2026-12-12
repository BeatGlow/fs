package fs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"

	"github.com/BeatGlow/fs/internal/errx"
)

// Class is the kind of failure an error reports, as [Classify] sees it. It
// lets an application decide what to do (ask for a password, show a trust
// prompt, retry later) without knowing which protocol failed.
type Class int

// Classes returned by [Classify].
const (
	// ClassOther is any error that fits no other class, including
	// [context.Canceled] and a nil error.
	ClassOther Class = iota

	// ClassAuth means the server refused the login ([ErrAuth]), or there
	// were no credentials to offer ([ErrNoCredentials]).
	ClassAuth

	// ClassPermission means the server refused access to a file or share
	// ([ErrPermission]) after a login it accepted.
	ClassPermission

	// ClassNotFound means a file, directory, share or export does not
	// exist ([ErrNotExist]).
	ClassNotFound

	// ClassUnreachable means the server could not be reached or the
	// connection to it was lost: name lookup failures, refused
	// connections, no route to the host, connection resets.
	ClassUnreachable

	// ClassTimeout means a deadline passed or the network timed out.
	ClassTimeout

	// ClassTrust means the server's host key or certificate was rejected
	// or not trusted ([ErrUntrusted]).
	ClassTrust

	// ClassUnsupported means the server or client lacks a feature the
	// operation needs ([errors.ErrUnsupported]). The error text names the
	// feature.
	ClassUnsupported

	// ClassServerChanged means the server is not the one the file system
	// first connected to ([ErrServerChanged]).
	ClassServerChanged
)

var classNames = [...]string{
	ClassOther:         "other",
	ClassAuth:          "auth",
	ClassPermission:    "permission",
	ClassNotFound:      "not-found",
	ClassUnreachable:   "unreachable",
	ClassTimeout:       "timeout",
	ClassTrust:         "trust",
	ClassUnsupported:   "unsupported",
	ClassServerChanged: "server-changed",
}

// String returns the class name, such as "auth" or "not-found".
func (c Class) String() string {
	if c >= 0 && int(c) < len(classNames) {
		return classNames[c]
	}
	return "Class(" + strconv.Itoa(int(c)) + ")"
}

// Classify returns the class of err. An error can match more than one
// class (an HTTP 401 matches both [ErrAuth] and [ErrPermission]), so the
// checks run in this fixed order and the first match wins:
//
//  1. nil and [context.Canceled]: [ClassOther]. A cancelled call failed
//     because the caller gave up, whatever error the cancellation caused.
//  2. [ErrServerChanged]: [ClassServerChanged].
//  3. [ErrUntrusted] and the certificate errors of [crypto/tls] and
//     [crypto/x509]: [ClassTrust]. Trust comes before unreachable because a
//     rejected certificate also ends the connection.
//  4. [ErrAuth] and [ErrNoCredentials]: [ClassAuth]. A source with no
//     stored password, or a provider that gave up, needs credentials just as
//     a refused login does. Auth comes before permission because a refused
//     login also matches [ErrPermission] in some protocols.
//  5. [errors.ErrUnsupported]: [ClassUnsupported].
//  6. [ErrPermission]: [ClassPermission].
//  7. [ErrNotExist]: [ClassNotFound].
//  8. [context.DeadlineExceeded], [os.ErrDeadlineExceeded] and any error in
//     the chain with a Timeout method that returns true: [ClassTimeout].
//     Timeout comes before unreachable, so a dial that times out is a
//     timeout.
//  9. A protocol's lost-connection error, [*net.DNSError], [net.ErrClosed],
//     a refused or reset connection, an unreachable host or network, a
//     broken pipe, or any other [*net.OpError]: [ClassUnreachable].
//  10. Anything else: [ClassOther].
func Classify(err error) Class {
	switch {
	case err == nil, errors.Is(err, context.Canceled):
		return ClassOther
	case errors.Is(err, ErrServerChanged):
		return ClassServerChanged
	case isTrust(err):
		return ClassTrust
	case errors.Is(err, ErrAuth), errors.Is(err, ErrNoCredentials):
		return ClassAuth
	case errors.Is(err, errors.ErrUnsupported):
		return ClassUnsupported
	case errors.Is(err, ErrPermission):
		return ClassPermission
	case errors.Is(err, ErrNotExist):
		return ClassNotFound
	case isTimeout(err):
		return ClassTimeout
	case isUnreachable(err):
		return ClassUnreachable
	}
	return ClassOther
}

func isTrust(err error) bool {
	if errors.Is(err, ErrUntrusted) {
		return true
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	_, ok := errors.AsType[x509.CertificateInvalidError](err)
	return ok
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	t, ok := errors.AsType[interface {
		error
		Timeout() bool
	}](err)
	return ok && t.Timeout()
}

func isUnreachable(err error) bool {
	for _, target := range []error{
		errx.ErrConnLost, net.ErrClosed,
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED,
		syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN,
		syscall.ENETDOWN, syscall.EPIPE,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	_, ok := errors.AsType[*net.OpError](err)
	return ok
}
