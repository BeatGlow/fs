package logx

import (
	"context"
	"log/slog"
	"net/url"
)

// Standard attribute keys.
const (
	KeyKind    = "fs.kind" // file system kind, e.g. "nfs"
	KeyHost    = "host"    // host[:port], never with userinfo
	KeyOp      = "op"      // operation, e.g. "readdir"
	KeyPath    = "path"    // path within the file system
	KeyErr     = "err"     // error value
	KeyAttempt = "attempt" // retry attempt, starting at 1
	KeyVersion = "version" // protocol version, e.g. "4.2"
	KeyStatus  = "status"  // HTTP status code
	KeyURL     = "url"     // URL with userinfo, query and fragment removed

	KeyInterface = "interface" // network interface name, e.g. "en0"
)

// Logger is a nil-safe logger. A nil Logger (the zero value) logs nothing.
type Logger struct {
	l *slog.Logger
}

// New returns a [Logger] writing to l. A nil l gives a disabled [Logger].
func New(l *slog.Logger) Logger { return Logger{l: l} }

// With returns a Logger that adds attrs to every record. On a disabled
// Logger it returns the disabled Logger.
func (lg Logger) With(attrs ...any) Logger {
	if lg.l == nil {
		return lg
	}
	return Logger{l: lg.l.With(attrs...)}
}

// Enabled reports whether a record at level would be written.
func (lg Logger) Enabled(ctx context.Context, level slog.Level) bool {
	if lg.l == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return lg.l.Enabled(ctx, level)
}

// Debug logs a protocol event.
func (lg Logger) Debug(ctx context.Context, msg string, attrs ...slog.Attr) {
	lg.log(ctx, slog.LevelDebug, msg, attrs)
}

// Warn logs degraded or insecure behaviour.
func (lg Logger) Warn(ctx context.Context, msg string, attrs ...slog.Attr) {
	lg.log(ctx, slog.LevelWarn, msg, attrs)
}

func (lg Logger) log(ctx context.Context, level slog.Level, msg string, attrs []slog.Attr) {
	if lg.l == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !lg.l.Enabled(ctx, level) {
		return
	}
	lg.l.LogAttrs(ctx, level, msg, attrs...)
}

// URL returns u for a log message or an error string: without userinfo,
// query and fragment, which can carry passwords, tokens and signatures (a
// presigned redirect target, ?access_token=). A nil u gives "".
func URL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	c.User = nil
	c.RawQuery, c.ForceQuery = "", false
	c.Fragment, c.RawFragment = "", ""
	return c.String()
}
