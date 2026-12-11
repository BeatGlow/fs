package fs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
)

// nilSafeOption mimics a protocol Option: a func type whose ApplyOpen must
// tolerate a nil value.
type nilSafeOption func(*int)

func (o nilSafeOption) ApplyOpen(c *OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "memory")
}

// TestOpenL1NilTypedOption checks that Open copes with a typed-nil option
// (a nil func value inside a non-nil OpenOption interface).
func TestOpenL1NilTypedOption(t *testing.T) {
	t.Parallel()
	var o nilSafeOption
	f, err := Open(context.Background(), "memory://", o)
	if err != nil || f == nil {
		t.Fatalf("Open = %v, %v", f, err)
	}
}

type kindOption struct{ kinds []string }

func (o kindOption) ApplyOpen(c *OpenConfig) { c.AddProtocolOption(o, o.kinds...) }

func TestNewOpenConfig(t *testing.T) {
	t.Parallel()
	l := slog.New(slog.NewTextHandler(io.Discard, nil))
	tests := []struct {
		name     string
		kind     string
		opts     []OpenOption
		wantErr  bool
		wantLog  *slog.Logger
		wantOpts int
	}{
		{name: "none", kind: "x"},
		{name: "nil option skipped", kind: "x", opts: []OpenOption{nil}},
		{name: "logger", kind: "x", opts: []OpenOption{WithLogger(l)}, wantLog: l},
		{name: "matching kind, case-insensitive", kind: "X", opts: []OpenOption{kindOption{[]string{"x", "y"}}}, wantOpts: 1},
		{name: "other kind", kind: "x", opts: []OpenOption{kindOption{[]string{"y"}}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := NewOpenConfig(tt.kind, tt.opts...)
			if tt.wantErr {
				if !errors.Is(err, ErrOptionKind) {
					t.Fatalf("err = %v, want ErrOptionKind", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Logger != tt.wantLog {
				t.Errorf("Logger = %v, want %v", cfg.Logger, tt.wantLog)
			}
			if n := len(cfg.ProtocolOptions(tt.kind)); n != tt.wantOpts {
				t.Errorf("ProtocolOptions = %d, want %d", n, tt.wantOpts)
			}
		})
	}
}

func TestNewOpenConfigLoggerNilIsDefault(t *testing.T) {
	t.Parallel()
	cfg, err := NewOpenConfig("x", WithLogger(nil))
	if err != nil || cfg.Logger == nil {
		t.Fatalf("cfg.Logger = %v, err = %v; want slog.Default()", cfg.Logger, err)
	}
}

func TestWithAddress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts []OpenOption
		want netip.Addr
	}{
		{name: "unset"},
		{name: "ipv4", opts: []OpenOption{WithAddress(netip.MustParseAddr("192.0.2.7"))}, want: netip.MustParseAddr("192.0.2.7")},
		{name: "zone kept", opts: []OpenOption{WithAddress(netip.MustParseAddr("fe80::1%en0"))}, want: netip.MustParseAddr("fe80::1%en0")},
		{name: "last wins", opts: []OpenOption{WithAddress(netip.MustParseAddr("192.0.2.7")), WithAddress(netip.MustParseAddr("192.0.2.8"))}, want: netip.MustParseAddr("192.0.2.8")},
		{name: "invalid clears", opts: []OpenOption{WithAddress(netip.MustParseAddr("192.0.2.7")), WithAddress(netip.Addr{})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := NewOpenConfig("smb", tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Address(); got != tt.want {
				t.Errorf("Address() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConfigDir(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts []OpenOption
		want string
	}{
		{name: "default", want: ConfigDir},
		{name: "option", opts: []OpenOption{WithConfigDir("/x")}, want: "/x"},
		{name: "last option wins", opts: []OpenOption{WithConfigDir("/x"), WithConfigDir("/y")}, want: "/y"},
		{name: "empty restores the default", opts: []OpenOption{WithConfigDir("/x"), WithConfigDir("")}, want: ConfigDir},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := NewOpenConfig("sftp", tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.ConfigDir(); got != tt.want {
				t.Errorf("ConfigDir() = %q, want %q", got, tt.want)
			}
		})
	}
}
