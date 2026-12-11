// Package errx builds sentinel errors that keep their own text while also
// matching a shared sentinel of package fs, so a package's existing error
// messages stay as they are and [errors.Is] still finds the shared class.
package errx

import "errors"

// ErrConnLost is matched by the connection-lost sentinels of the protocol
// packages. It is internal: callers see these errors through
// fs.Classify, which reports them as unreachable.
var ErrConnLost = errors.New("connection lost")

// New returns an error whose text is msg and which matches each of also with
// [errors.Is]. Use it for package-level sentinels.
func New(msg string, also ...error) error {
	return &tagged{msg: msg, also: also}
}

// Wrap returns an error with the text of err that matches err and each of
// also with [errors.Is] and [errors.As]. It returns nil for a nil err.
func Wrap(err error, also ...error) error {
	if err == nil {
		return nil
	}
	return &wrapped{err: err, also: also}
}

type tagged struct {
	msg  string
	also []error
}

func (e *tagged) Error() string   { return e.msg }
func (e *tagged) Unwrap() []error { return e.also }

type wrapped struct {
	err  error
	also []error
}

func (e *wrapped) Error() string { return e.err.Error() }

func (e *wrapped) Unwrap() []error {
	return append([]error{e.err}, e.also...)
}
