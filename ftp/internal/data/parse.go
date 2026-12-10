package data

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ErrBadReply matches EPSV and PASV replies that can't be parsed.
var ErrBadReply = errors.New("ftp: malformed passive reply")

// ParseEPSV parses the text of a 229 reply (RFC 2428 §3):
// "Entering Extended Passive Mode (|||port|)". The delimiter is any
// printable ASCII character; the network and address fields are empty, so
// the data host is the control connection's peer.
func ParseEPSV(msg string) (uint16, error) {
	_, s, ok := strings.Cut(msg, "(")
	if !ok {
		return 0, fmt.Errorf("%w: no '(' in %q", ErrBadReply, clip(msg))
	}
	if len(s) < 5 {
		return 0, fmt.Errorf("%w: %q", ErrBadReply, clip(msg))
	}
	d := s[0]
	if d < 33 || d > 126 || s[1] != d || s[2] != d {
		return 0, fmt.Errorf("%w: %q", ErrBadReply, clip(msg))
	}
	s = s[3:]
	j := strings.IndexByte(s, d)
	if j < 1 || j+1 >= len(s) || s[j+1] != ')' {
		return 0, fmt.Errorf("%w: %q", ErrBadReply, clip(msg))
	}
	port, err := parsePort(s[:j])
	if err != nil {
		return 0, fmt.Errorf("%w: %q", ErrBadReply, clip(msg))
	}
	return port, nil
}

// ParsePASV parses the text of a 227 reply. RFC 1123 §4.1.2.6: the client
// must scan for the six numbers h1,h2,h3,h4,p1,p2 rather than rely on the
// parentheses, which some servers leave out.
func ParsePASV(msg string) (netip.AddrPort, error) {
	for i := 0; i < len(msg); i++ {
		if !isDigit(msg[i]) || (i > 0 && isDigit(msg[i-1])) {
			continue
		}
		if ap, ok := sixNumbers(msg[i:]); ok {
			return ap, nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("%w: %q", ErrBadReply, clip(msg))
}

// sixNumbers parses "h1,h2,h3,h4,p1,p2" at the start of s. Spaces around
// commas are tolerated.
func sixNumbers(s string) (netip.AddrPort, bool) {
	var v [6]byte
	for k := range 6 {
		j := 0
		for j < len(s) && j < 4 && isDigit(s[j]) {
			j++
		}
		if j == 0 || j > 3 {
			return netip.AddrPort{}, false
		}
		n, err := strconv.Atoi(s[:j])
		if err != nil || n > 255 {
			return netip.AddrPort{}, false
		}
		v[k] = byte(n) //nolint:gosec // n <= 255 was checked
		s = s[j:]
		if k == 5 {
			break
		}
		s = strings.TrimLeft(s, " ")
		if s == "" || s[0] != ',' {
			return netip.AddrPort{}, false
		}
		s = strings.TrimLeft(s[1:], " ")
	}
	if len(s) > 0 && isDigit(s[0]) {
		return netip.AddrPort{}, false
	}
	addr := netip.AddrFrom4([4]byte{v[0], v[1], v[2], v[3]})
	return netip.AddrPortFrom(addr, uint16(v[4])<<8|uint16(v[5])), true
}

// FormatPORT returns the argument of PORT for ap, which must be IPv4
// (RFC 959 §4.1.2).
func FormatPORT(ap netip.AddrPort) string {
	a := ap.Addr().Unmap().As4()
	p := ap.Port()
	return fmt.Sprintf("%d,%d,%d,%d,%d,%d", a[0], a[1], a[2], a[3], p>>8, p&0xff)
}

// FormatEPRT returns the argument of EPRT for ap (RFC 2428 §2).
func FormatEPRT(ap netip.AddrPort) string {
	a := ap.Addr()
	if a.Is4() || a.Is4In6() {
		return fmt.Sprintf("|1|%s|%d|", a.Unmap(), ap.Port())
	}
	return fmt.Sprintf("|2|%s|%d|", a.WithZone(""), ap.Port())
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, ErrBadReply
	}
	return uint16(n), nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func clip(s string) string {
	const n = 64
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
