package data

import (
	"errors"
	"net/netip"
	"testing"
)

func TestParseEPSV(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want uint16
		ok   bool
	}{
		{name: "standard", in: "Entering Extended Passive Mode (|||6446|)", want: 6446, ok: true},
		{name: "other delimiter", in: "EPSV ok (!!!21!)", want: 21, ok: true},
		{name: "no parenthesis", in: "Entering Extended Passive Mode |||6446|", ok: false},
		{name: "port zero", in: "(|||0|)", ok: false},
		{name: "port too big", in: "(|||65536|)", ok: false},
		{name: "mixed delimiters", in: "(||!6446|)", ok: false},
		{name: "no closing", in: "(|||6446|", ok: false},
		{name: "address given", in: "(|1|10.0.0.1|6446|)", ok: false},
		{name: "space delimiter", in: "(   6446 )", ok: false},
		{name: "short", in: "(|||)", ok: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseEPSV(tc.in)
			if (err == nil) != tc.ok || got != tc.want {
				t.Errorf("ParseEPSV(%q) = %d, %v; want %d, ok=%v", tc.in, got, err, tc.want, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrBadReply) {
				t.Errorf("ParseEPSV(%q) error = %v, want ErrBadReply", tc.in, err)
			}
		})
	}
}

func TestParsePASV(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "standard", in: "Entering Passive Mode (192,168,1,2,19,136).", want: "192.168.1.2:5000"},
		{name: "no parentheses", in: "Entering Passive Mode 10,0,0,1,0,21", want: "10.0.0.1:21"},
		{name: "spaces", in: "=127, 0, 0, 1, 4, 1", want: "127.0.0.1:1025"},
		{name: "leading numbers", in: "227 is code; 1,2,3,4,5,6 here", want: "1.2.3.4:1286"},
		{name: "octet too big", in: "(256,0,0,1,1,1)", want: ""},
		{name: "five numbers", in: "(1,2,3,4,5)", want: ""},
		{name: "seven numbers", in: "(1,2,3,4,5,6,7)", want: "1.2.3.4:1286"},
		{name: "long number", in: "(1111,2,3,4,5,6)", want: ""},
		{name: "nothing", in: "no address", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParsePASV(tc.in)
			if tc.want == "" {
				if err == nil {
					t.Errorf("ParsePASV(%q) = %v, want error", tc.in, got)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Errorf("ParsePASV(%q) = %v, %v; want %s", tc.in, got, err, tc.want)
			}
		})
	}
}

func TestFormatPORT(t *testing.T) {
	t.Parallel()
	ap := netip.MustParseAddrPort("192.168.1.2:5000")
	if got, want := FormatPORT(ap), "192,168,1,2,19,136"; got != want {
		t.Errorf("FormatPORT(%v) = %q, want %q", ap, got, want)
	}
	if got, want := FormatEPRT(ap), "|1|192.168.1.2|5000|"; got != want {
		t.Errorf("FormatEPRT(%v) = %q, want %q", ap, got, want)
	}
	ap6 := netip.MustParseAddrPort("[fe80::1%en0]:21")
	if got, want := FormatEPRT(ap6), "|2|fe80::1|21|"; got != want {
		t.Errorf("FormatEPRT(%v) = %q, want %q", ap6, got, want)
	}
}

func TestCheckPASV(t *testing.T) {
	t.Parallel()
	peer := netip.MustParseAddr("203.0.113.5")
	private := netip.MustParseAddrPort("10.0.0.5:3000")
	foreign := netip.MustParseAddrPort("198.51.100.7:3000")
	same := netip.MustParseAddrPort("203.0.113.5:3000")
	tests := []struct {
		name string
		ap   netip.AddrPort
		cfg  Config
		want string
		err  error
	}{
		{name: "same address", ap: same, want: "203.0.113.5:3000"},
		{name: "NAT rewrite", ap: private, want: "203.0.113.5:3000"},
		{name: "foreign rewritten", ap: foreign, want: "203.0.113.5:3000"},
		{name: "server policy refuses foreign", ap: foreign, cfg: Config{Policy: PassiveServer}, err: ErrForeign},
		{name: "server policy allowed", ap: foreign, cfg: Config{Policy: PassiveServer, AllowForeign: true}, want: "198.51.100.7:3000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := checkPASV(tc.ap, peer, &tc.cfg)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Errorf("checkPASV(%v) error = %v, want %v", tc.ap, err, tc.err)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Errorf("checkPASV(%v) = %v, %v; want %s", tc.ap, got, err, tc.want)
			}
		})
	}
}

func FuzzParsePASV(f *testing.F) {
	for _, s := range []string{"Entering Passive Mode (192,168,1,2,19,136).", "1,2,3,4,5,6", "(|||21|)", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ap, err := ParsePASV(s); err == nil && !ap.Addr().Is4() {
			t.Fatalf("ParsePASV(%q) = %v, not IPv4", s, ap)
		}
		if p, err := ParseEPSV(s); err == nil && p == 0 {
			t.Fatalf("ParseEPSV(%q) = 0 without error", s)
		}
	})
}
