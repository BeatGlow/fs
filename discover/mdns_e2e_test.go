package discover

import (
	"net"
	"net/netip"
	"testing"
	"testing/synctest"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BeatGlow/fs/discover/internal/mdns"
)

// loopNet is a one-interface mdns.Network whose link delivers what the test
// pushes and discards what the backend sends.
type loopNet struct{ in chan mdns.Packet }

func (loopNet) Interfaces() ([]mdns.Interface, error) {
	return []mdns.Interface{{
		Name: "en0", Index: 2, Flags: net.FlagUp | net.FlagMulticast,
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/24")},
	}}, nil
}

func (n loopNet) Open(_ mdns.Interface, v6, _ bool) (mdns.Link, error) {
	if v6 {
		return nil, net.ErrClosed
	}
	return &loopLink{in: n.in, done: make(chan struct{})}, nil
}

type loopLink struct {
	in   chan mdns.Packet
	done chan struct{}
}

func (l *loopLink) Recv(buf []byte) (mdns.Packet, error) {
	select {
	case p := <-l.in:
		p.Data = buf[:copy(buf, p.Data)]
		return p, nil
	case <-l.done:
		return mdns.Packet{}, net.ErrClosed
	}
}
func (*loopLink) Send([]byte, netip.AddrPort) error { return nil }
func (*loopLink) Listening() bool                   { return false }
func (l *loopLink) Close() error                    { close(l.done); return nil }

// TestMDNSBackendEndToEnd runs the real mDNS backend against a fake network
// and checks what the neighbourhood shows.
func TestMDNSBackendEndToEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in := make(chan mdns.Packet, 4)
		be := mdns.New(mdns.Config{Network: loopNet{in: in}})
		nb := browse(t, nil, withBackends(be))
		const inst = "Music._nfs._tcp.local."
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
		_ = b.StartQuestions()
		_ = b.StartAnswers()
		h := func(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
			return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 120}
		}
		_ = b.PTRResource(h("_nfs._tcp.local.", dnsmessage.TypePTR), dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(inst)})
		_ = b.StartAuthorities()
		_ = b.StartAdditionals()
		_ = b.SRVResource(h(inst, dnsmessage.TypeSRV), dnsmessage.SRVResource{Port: 2049, Target: dnsmessage.MustNewName("nas.local.")})
		_ = b.TXTResource(h(inst, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{"path=/export/music"}})
		_ = b.AResource(h("nas.local.", dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{192, 168, 1, 20}})
		msg, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		in <- mdns.Packet{Data: msg, Src: netip.MustParseAddrPort("192.168.1.20:5353"), TTL: 255}
		synctest.Wait()
		info, err := nb.Stat("Music (nfs)")
		if err != nil {
			t.Fatalf("entries %v: %v", names(t, nb), err)
		}
		si := info.Sys().(*ServerInfo)
		if si.Kind != "nfs" || si.Sources[0] != MDNS || si.Path != "/export/music" {
			t.Errorf("info = %+v", si)
		}
		if got := nb.b.tbl.lookup("Music (nfs)").pinnedAddr().String(); got != "192.168.1.20" {
			t.Errorf("pinned address = %q, want the announcing address", got)
		}
		if si.Host != "nas.local" {
			t.Errorf("Info.Host = %q, want the announced name for display", si.Host)
		}
		if got := nb.b.tbl.lookup("Music (nfs)").URL().String(); got != "nfs://nas.local/export/music" {
			t.Errorf("URL = %q", got)
		}
	})
}
