package netbios

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestNodeStatusRequest(t *testing.T) {
	t.Parallel()
	got := nodeStatusRequest(0x1234, true)
	want := "\x12\x34\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00" +
		"\x20CK" + strings.Repeat("A", 30) + "\x00" + "\x00\x21\x00\x01"
	if string(got) != want {
		t.Errorf("broadcast request =\n%q\nwant\n%q", got, want)
	}
	if u := nodeStatusRequest(7, false); u[2] != 0 || u[3] != 0 || u[1] != 7 {
		t.Errorf("unicast request flags = %x %x", u[2], u[3])
	}
}

func TestParseNodeStatus(t *testing.T) {
	t.Parallel()
	good := statusResponse(0xbeef, windowsHost("DESKTOP-1", "WORKGROUP")...)
	mut := func(f func([]byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	tests := []struct {
		name      string
		in        []byte
		wantNames int
		wantErr   bool
	}{
		{"windows", good, 4, false},
		{"request not response", mut(func(b []byte) []byte { b[2] = 0; return b }), 0, true},
		{"nonzero opcode", mut(func(b []byte) []byte { b[2] |= 0x28; return b }), 0, true},
		{"nonzero rcode", mut(func(b []byte) []byte { b[3] = 3; return b }), 0, true},
		{"has question", mut(func(b []byte) []byte { b[5] = 1; return b }), 0, true},
		{"no answer", mut(func(b []byte) []byte { b[7] = 0; return b }), 0, true},
		{"short header", good[:11], 0, true},
		{"empty", nil, 0, true},
		{"truncated in name", good[:20], 0, true},
		{"truncated rdata", good[:len(good)-60], 0, true},
		{"pointer in name", mut(func(b []byte) []byte { b[12] = 0xc0; return b }), 0, true},
		{"label too long for packet", mut(func(b []byte) []byte { b[12] = 60; return b[:50] }), 0, true},
		{"wrong type", mut(func(b []byte) []byte { b[12+34+1] = 0x20; return b }), 0, true},
		{"wrong class", mut(func(b []byte) []byte { b[12+34+3] = 3; return b }), 0, true},
		{"rdlength zero", mut(func(b []byte) []byte { b[12+34+8], b[12+34+9] = 0, 0; return b }), 0, true},
		{"names exceed rdata", mut(func(b []byte) []byte { b[12+34+10] = 200; return b }), 0, true},
		{"unprintable name dropped", statusResponse(1, nbName{"A\x01B", 0x20, fActive}, nbName{"OK", 0x20, fActive}), 1, false},
		{"blank name dropped", statusResponse(1, nbName{"", 0x20, fActive}), 0, false},
		{"zero names", statusResponse(1), 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			st, err := parseNodeStatus(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && len(st.names) != tt.wantNames {
				t.Errorf("names = %+v, want %d", st.names, tt.wantNames)
			}
		})
	}
	if st, _ := parseNodeStatus(good); st.id != 0xbeef || st.names[0].name != "DESKTOP-1" || st.names[2].suffix != 0x20 {
		t.Errorf("parsed = %+v", st)
	}
}

func TestParseNodeStatusCapsNames(t *testing.T) {
	t.Parallel()
	var names []nbName
	for range 200 {
		names = append(names, nbName{"N", 0x03, fActive})
	}
	st, err := parseNodeStatus(statusResponse(1, names...))
	if err != nil || len(st.names) != maxNames {
		t.Errorf("names = %d, err = %v; want %d", len(st.names), err, maxNames)
	}
}

func TestSummarize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		names       []nbName
		server, grp string
	}{
		{"windows", windowsHost("PC", "HOME"), "PC", "HOME"},
		{"workstation only", []nbName{{"PC", 0x00, fActive}, {"HOME", 0x00, fActive | fGroup}}, "", "HOME"},
		{"group named like server ignored", []nbName{{"HOME", 0x20, fActive | fGroup}}, "", ""},
		{"conflicting name skipped", []nbName{{"BAD", 0x20, fActive | 0x0800}, {"GOOD", 0x20, fActive}}, "GOOD", ""},
		{"deregistering name skipped", []nbName{{"BAD", 0x20, fActive | 0x1000}}, "", ""},
		{"first wins", []nbName{{"A", 0x20, fActive}, {"B", 0x20, fActive}, {"W1", 0x00, fGroup}, {"W2", 0x00, fGroup}}, "A", "W1"},
		{"empty", nil, "", ""},
	}
	for _, tt := range tests {
		st, err := parseNodeStatus(statusResponse(1, tt.names...))
		if err != nil {
			t.Fatal(err)
		}
		if s := st.summarize(); s.server != tt.server || s.group != tt.grp {
			t.Errorf("%s: summarize = %+v, want %q %q", tt.name, s, tt.server, tt.grp)
		}
	}
}

func TestIsHostName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{"PC-1": true, "a.b_c": true, "": false, "a b": false, "a/b": false, "a@b": false, "é": false, strings.Repeat("a", 254): false} {
		if got := isHostName(in); got != want {
			t.Errorf("isHostName(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestBroadcastOf(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"192.168.1.5/24": "192.168.1.255", "10.1.2.3/8": "10.255.255.255", "172.16.5.9/20": "172.16.15.255", "10.0.0.1/30": "10.0.0.3"} {
		if got := broadcastOf(netip.MustParsePrefix(in)); got != netip.MustParseAddr(want) {
			t.Errorf("broadcastOf(%s) = %v, want %s", in, got, want)
		}
	}
}

func TestOptionsResolved(t *testing.T) {
	t.Parallel()
	o, err := Options{}.resolved()
	if err != nil || o.TTL != defaultTTL || o.MaxPacket != defaultMaxPacket || o.Now == nil {
		t.Errorf("resolved() = %+v, %v", o, err)
	}
	for _, bad := range []string{"::1", "224.0.0.1", "0.0.0.0"} {
		if _, err := New(Options{Hosts: []netip.Addr{netip.MustParseAddr(bad)}}); err == nil {
			t.Errorf("New accepted host %s", bad)
		}
	}
}

func FuzzNodeStatus(f *testing.F) {
	f.Add(statusResponse(1, windowsHost("DESKTOP-1", "WORKGROUP")...))
	f.Add(statusResponse(2))
	f.Add(nodeStatusRequest(3, true))
	f.Add([]byte{0, 1, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, p []byte) {
		st, err := parseNodeStatus(p)
		if err != nil {
			return
		}
		if len(st.names) > maxNames {
			t.Fatalf("%d names", len(st.names))
		}
		for _, n := range st.names {
			if n.name == "" || len(n.name) > 15 || strings.ContainsFunc(n.name, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				t.Fatalf("bad name %q", n.name)
			}
		}
		_ = st.summarize()
		if binary.BigEndian.Uint16(p) != st.id {
			t.Fatalf("id %d", st.id)
		}
	})
}
