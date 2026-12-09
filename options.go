package fs

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
)

// OpenConfig holds the options passed to Open. Openers read it; callers
// set it through OpenOption values.
type OpenConfig struct {
	// Credentials supplies user names and secrets when the server asks
	// for them. Nil means only credentials in the URL, if any, are used.
	Credentials CredentialsProvider

	// Logger receives log records from the file system. It is nil when no
	// WithLogger option was given, which means nothing is logged; Open sets
	// it to slog.Default() for WithLogger(nil). Protocol packages wrap it
	// with internal/logx.
	Logger *slog.Logger

	protocol []protocolOption
}

type protocolOption struct {
	kinds []string
	value any
}

// AddProtocolOption records v as an option for the file system kinds
// listed. Protocol packages call it from the ApplyOpen method of their
// option type; their opener reads the values back with ProtocolOptions.
// Open fails if an option does not list the kind being opened.
func (c *OpenConfig) AddProtocolOption(v any, kinds ...string) {
	lower := make([]string, len(kinds))
	for i, k := range kinds {
		lower[i] = strings.ToLower(k)
	}
	c.protocol = append(c.protocol, protocolOption{kinds: lower, value: v})
}

// ProtocolOptions returns, in the order given to Open, the values added
// for kind with AddProtocolOption.
func (c *OpenConfig) ProtocolOptions(kind string) []any {
	kind = strings.ToLower(kind)
	var out []any
	for _, o := range c.protocol {
		if slices.Contains(o.kinds, kind) {
			out = append(out, o.value)
		}
	}
	return out
}

// OpenOption configures Open. The fs package provides WithCredentials and
// WithLogger; protocol packages provide options of their own (for example
// http.WithStatMissing) whose ApplyOpen calls AddProtocolOption.
type OpenOption interface {
	ApplyOpen(c *OpenConfig)
}

type openOptionFunc func(*OpenConfig)

func (f openOptionFunc) ApplyOpen(c *OpenConfig) { f(c) }

// WithCredentials makes Open pass p to the file system, which calls it
// when the server requires a login.
func WithCredentials(p CredentialsProvider) OpenOption {
	return openOptionFunc(func(c *OpenConfig) { c.Credentials = p })
}

// WithLogger makes the file system log through l. Without WithLogger
// nothing is logged, not even warnings. WithLogger(nil) logs through
// slog.Default(), so the application's slog.SetDefault controls output.
// Other logging libraries plug in through a slog.Handler.
func WithLogger(l *slog.Logger) OpenOption {
	return openOptionFunc(func(c *OpenConfig) {
		if l == nil {
			l = slog.Default()
		}
		c.Logger = l
	})
}

// ErrOptionKind is returned by Open when a protocol option is given for a
// different kind of file system than the URI names, for example an http
// option with an nfs:// URI.
var ErrOptionKind = errors.New("fs: option does not apply to this file system kind")
