// Package portrange holds user-configured ranges of local ports and binds
// listeners inside them. Protocols that must accept a connection from a
// server, such as FTP in active mode, take their ports from here so that a
// firewall can be opened for a known range.
package portrange

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// Range is an inclusive range of TCP or UDP ports.
type Range struct {
	// Start is the first port. It is at least 1.
	Start uint16

	// End is the last port, at least Start.
	End uint16
}

// ErrInvalid matches a malformed or empty range.
var ErrInvalid = errors.New("invalid port range")

// New returns the range from start to end, in either order. Port 0 is not
// a port.
func New(start, end uint16) (Range, error) {
	if start > end {
		start, end = end, start
	}
	if start == 0 {
		return Range{}, fmt.Errorf("%w: port 0", ErrInvalid)
	}
	return Range{Start: start, End: end}, nil
}

// UnmarshalText parses "start-end" or a single port.
func (r *Range) UnmarshalText(b []byte) error {
	s := strings.TrimSpace(string(b))
	lo, hi, found := strings.Cut(s, "-")
	if !found {
		hi = lo
	}
	a, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	b2, err2 := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("%w: %q, want start-end", ErrInvalid, s)
	}
	nr, err := New(uint16(a), uint16(b2))
	if err != nil {
		return err
	}
	*r = nr
	return nil
}

// MarshalText formats the range as "start-end".
func (r Range) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// String formats the range as "start-end".
func (r Range) String() string {
	return strconv.Itoa(int(r.Start)) + "-" + strconv.Itoa(int(r.End))
}

// Size returns the number of ports in the range.
func (r Range) Size() int { return int(r.End) - int(r.Start) + 1 }

// maxTries bounds the ports Listen tries in one call.
const maxTries = 256

// Listen opens a TCP listener on ip at a port from ranges. It starts at a
// random port and walks on from there, skipping ports in use, so that each
// port is tried at most once. With no ranges the system picks
// a port. It fails when every port tried is taken.
func Listen(ctx context.Context, ip netip.Addr, ranges []Range) (net.Listener, error) {
	var lc net.ListenConfig
	if len(ranges) == 0 {
		return lc.Listen(ctx, "tcp", netip.AddrPortFrom(ip, 0).String())
	}
	total := 0
	for _, r := range ranges {
		total += r.Size()
	}
	tries := min(total, maxTries)
	start := rand.IntN(total) //nolint:gosec // port choice needs no secrecy
	var last error
	for i := range tries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		port := pick(ranges, (start+i)%total)
		ln, err := lc.Listen(ctx, "tcp", netip.AddrPortFrom(ip, port).String())
		if err == nil {
			return ln, nil
		}
		last = err
		if !errors.Is(err, syscall.EADDRINUSE) && !errors.Is(err, syscall.EACCES) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no free port in %s: %w", Format(ranges), last)
}

// pick returns the n-th port of the concatenated ranges.
func pick(ranges []Range, n int) uint16 {
	for _, r := range ranges {
		if n < r.Size() {
			return r.Start + uint16(n) //nolint:gosec // n < Size, so the sum fits
		}
		n -= r.Size()
	}
	return ranges[len(ranges)-1].End
}

// Format joins ranges with commas.
func Format(ranges []Range) string {
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}
