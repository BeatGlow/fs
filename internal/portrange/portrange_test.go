package portrange

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestUnmarshalText(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want Range
		err  bool
	}{
		{in: "1234", want: Range{1234, 1234}},
		{in: "5000-6000", want: Range{5000, 6000}},
		{in: " 6000 - 5000 ", want: Range{5000, 6000}},
		{in: "0", err: true},
		{in: "0-10", err: true},
		{in: "70000", err: true},
		{in: "a-b", err: true},
		{in: "", err: true},
	}
	for _, tc := range tests {
		var r Range
		err := r.UnmarshalText([]byte(tc.in))
		if tc.err {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("UnmarshalText(%q) error = %v, want ErrInvalid", tc.in, err)
			}
			continue
		}
		if err != nil || r != tc.want {
			t.Errorf("UnmarshalText(%q) = %v, %v; want %v", tc.in, r, err, tc.want)
		}
	}
	b, _ := Range{1, 2}.MarshalText()
	if string(b) != "1-2" {
		t.Errorf("MarshalText() = %q, want 1-2", b)
	}
	if got := Format([]Range{{1, 1}, {5, 9}}); got != "1-1,5-9" {
		t.Errorf("Format() = %q", got)
	}
}

func TestPick(t *testing.T) {
	t.Parallel()
	rs := []Range{{10, 12}, {20, 20}, {30, 31}}
	want := []uint16{10, 11, 12, 20, 30, 31}
	for i, w := range want {
		if got := pick(rs, i); got != w {
			t.Errorf("pick(%d) = %d, want %d", i, got, w)
		}
	}
}

func TestListen(t *testing.T) {
	t.Parallel()
	lo := netip.MustParseAddr("127.0.0.1")
	ctx := context.Background()

	// Find two free adjacent-ish ports by asking the system.
	a := free(t)
	ln, err := Listen(ctx, lo, []Range{{a, a}})
	if err != nil {
		t.Fatalf("Listen(%d) error = %v", a, err)
	}
	if got := ln.Addr().(*net.TCPAddr).Port; got != int(a) {
		t.Errorf("Listen port = %d, want %d", got, a)
	}
	// The only port is taken now.
	if _, err := Listen(ctx, lo, []Range{{a, a}}); err == nil {
		t.Errorf("Listen on a taken port succeeded")
	}
	b := free(t)
	ln2, err := Listen(ctx, lo, []Range{{a, a}, {b, b}})
	if err != nil {
		t.Fatalf("Listen with one free port: %v", err)
	}
	if got := ln2.Addr().(*net.TCPAddr).Port; got != int(b) {
		t.Errorf("Listen port = %d, want the free %d", got, b)
	}
	_ = ln.Close()
	_ = ln2.Close()

	sys, err := Listen(ctx, lo, nil)
	if err != nil {
		t.Fatalf("Listen(no ranges): %v", err)
	}
	_ = sys.Close()

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Listen(cctx, lo, []Range{{a, a}}); !errors.Is(err, context.Canceled) {
		t.Errorf("Listen(cancelled) = %v, want Canceled", err)
	}
}

// free returns a port that was free a moment ago.
func free(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // a port fits
}
