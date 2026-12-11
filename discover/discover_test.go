package discover

import (
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover/internal/registry"
)

func TestBuildURL(t *testing.T) {
	t.Parallel()
	ap := netip.MustParseAddrPort
	tests := []struct {
		name string
		info ServerInfo
		want string
	}{
		{"nfs default port omitted", ServerInfo{Kind: "nfs", Host: "nas.local", Port: 2049, Path: "/export/music"}, "nfs://nas.local/export/music"},
		{"nfs other port", ServerInfo{Kind: "nfs", Host: "nas.local", Port: 3049, Path: "/x"}, "nfs://nas.local:3049/x"},
		{"smb with domain and user", ServerInfo{Kind: "smb", Host: "nas", Port: 445, Domain: "WORKGROUP", User: "alice"}, "smb://WORKGROUP;alice@nas/"},
		{"smb with domain only", ServerInfo{Kind: "smb", Host: "nas", Port: 445, Domain: "HOME"}, "smb://nas/"},
		{"smb with domain and user", ServerInfo{Kind: "smb", Host: "nas", Port: 445, Domain: "HOME", User: "alice"}, "smb://HOME;alice@nas/"},
		{"smb share path", ServerInfo{Kind: "smb", Host: "capsule.local", Port: 445, Path: "/Data"}, "smb://capsule.local/Data"},
		{"domain ignored for other kinds", ServerInfo{Kind: "sftp", Host: "h", Port: 22, Domain: "D", User: "bob"}, "sftp://bob@h/"},
		{"webdavs default port", ServerInfo{Kind: "webdavs", Host: "h", Port: 443, Path: "/dav", User: "u"}, "webdavs://u@h/dav"},
		{"webdav 8080", ServerInfo{Kind: "webdav", Host: "h", Port: 8080}, "webdav://h:8080/"},
		{"ftp", ServerInfo{Kind: "ftp", Host: "h", Port: 21}, "ftp://h/"},
		{"first address when no host", ServerInfo{Kind: "nfs", Port: 2049, Addrs: []netip.AddrPort{ap("192.168.1.9:2049")}}, "nfs://192.168.1.9/"},
		{"address with non-default port", ServerInfo{Kind: "sftp", Port: 2222, Addrs: []netip.AddrPort{ap("10.0.0.2:2222")}}, "sftp://10.0.0.2:2222/"},
		{"ipv6 literal", ServerInfo{Kind: "sftp", Port: 22, Addrs: []netip.AddrPort{ap("[2001:db8::1]:22")}}, "sftp://[2001:db8::1]/"},
		{"ipv6 zone", ServerInfo{Kind: "sftp", Port: 22, Addrs: []netip.AddrPort{ap("[fe80::1%en0]:22")}}, "sftp://[fe80::1%25en0]/"},
		{"address matching the port first", ServerInfo{Kind: "ftp", Port: 21, Addrs: []netip.AddrPort{ap("10.0.0.1:99"), ap("10.0.0.2:21")}}, "ftp://10.0.0.2/"},
		{"port unknown", ServerInfo{Kind: "upnp", Host: "h", Path: "/desc.xml"}, "upnp://h/?desc=%2Fdesc.xml"},
		{"upnp description path", ServerInfo{Kind: "upnp", Port: 8200, Addrs: []netip.AddrPort{ap("192.168.1.5:8200")}, Path: "/rootDesc.xml"}, "upnp://192.168.1.5:8200/?desc=%2FrootDesc.xml"},
		{"user needing escapes", ServerInfo{Kind: "ftp", Host: "h", Port: 21, User: "a b"}, "ftp://a%20b@h/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u := buildURL(tt.info)
			if got := u.String(); got != tt.want {
				t.Errorf("URL = %q, want %q", got, tt.want)
			}
			if _, hasPW := u.User.Password(); hasPW {
				t.Error("URL carries a password")
			}
		})
	}
}

func TestMergeAcrossSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, n := newFakeBackend(registry.MDNS), newFakeBackend(registry.NetBIOS)
		nb := browse(t, []*fakeBackend{m, n})
		smb := func(src registry.Source, id, name, host string) registry.Announcement {
			a := ann(src, id, name, host, "192.168.1.20:445")
			a.Kind = "smb"
			return a
		}
		nbA := smb(registry.NetBIOS, "NAS@192.168.1.20", "NAS", "NAS")
		nbA.Domain = "HOME"
		n.send(nbA)
		synctest.Wait()
		mA := smb(registry.MDNS, "nas._smb._tcp.local.", "Family NAS", "nas.local")
		mA.Model = "Xserve"
		mA.Attrs = map[string]string{"x": "1"}
		m.send(mA)
		synctest.Wait()
		servers, _ := nb.b.tbl.snapshot()
		if len(servers) != 1 {
			t.Fatalf("%d servers, want 1 merged: %v", len(servers), names(t, nb))
		}
		info := servers[0].Info()
		if info.Name != "Family NAS" || info.Host != "nas.local" || info.Domain != "HOME" || info.Model != "Xserve" || info.Port != 445 {
			t.Errorf("merged info = %+v", info)
		}
		if !slices.Equal(info.Sources, []Source{MDNS, NetBIOS}) {
			t.Errorf("sources = %v", info.Sources)
		}
		// NetBIOS answered first, and a bare NetBIOS name is not pinned as
		// the URL host (a unicast DNS lookup could be answered from off the
		// link): the URL uses the address that answered. The later mDNS
		// name improves Info.Host but does not redirect the URL.
		if got, want := servers[0].URL().String(), "smb://192.168.1.20/"; got != want {
			t.Errorf("URL = %q, want %q", got, want)
		}
		if info.Version < 2 {
			t.Errorf("version %d did not advance with the merge", info.Version)
		}
		// One source leaving keeps the server; the last one removes it.
		mA.Gone = true
		m.send(mA)
		synctest.Wait()
		if got := servers[0].Info(); got.Host != "NAS" || len(got.Sources) != 1 {
			t.Errorf("after mDNS goodbye: %+v", got)
		}
		nbA.Gone = true
		n.send(nbA)
		synctest.Wait()
		if got := names(t, nb); len(got) != 0 {
			t.Errorf("entries after both left: %v", got)
		}
	})
}

func TestSeparateServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		a := ann(registry.MDNS, "a", "Music", "nas.local", "192.168.1.20:2049")
		a.Path = "/export/music"
		b := ann(registry.MDNS, "b", "Video", "nas.local", "192.168.1.20:2049")
		b.Path = "/export/video"
		other := ann(registry.MDNS, "c", "Other", "box.local", "192.168.1.21:2049")
		sftp := ann(registry.MDNS, "d", "Music", "nas.local", "192.168.1.20:22")
		sftp.Kind = "sftp"
		for _, x := range []registry.Announcement{a, b, other, sftp} {
			m.send(x)
		}
		synctest.Wait()
		want := []string{"Music (disctest)", "Music (sftp)", "Other (disctest)", "Video (disctest)"}
		if got := names(t, nb); !slices.Equal(got, want) {
			t.Errorf("entries = %v, want %v", got, want)
		}
	})
}

func TestEntryNamesUniqueAndStable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		for i, host := range []string{"a.local", "b.local", "c.local"} {
			m.send(ann(registry.MDNS, host, "Share", host, "192.168.1."+string(rune('1'+i))+":1"))
		}
		synctest.Wait()
		want := []string{"Share (disctest)", "Share (disctest) (2)", "Share (disctest) (3)"}
		if got := names(t, nb); !slices.Equal(got, want) {
			t.Fatalf("entries = %v, want %v", got, want)
		}
		before, _ := nb.Stat("Share (disctest) (2)")
		// The first leaves; the others keep their names.
		gone := ann(registry.MDNS, "a.local", "Share", "a.local", "192.168.1.1:1")
		gone.Gone = true
		m.send(gone)
		synctest.Wait()
		want = []string{"Share (disctest) (2)", "Share (disctest) (3)"}
		if got := names(t, nb); !slices.Equal(got, want) {
			t.Errorf("entries after removal = %v, want %v", got, want)
		}
		after, err := nb.Stat("Share (disctest) (2)")
		if err != nil || !before.ModTime().Equal(after.ModTime()) {
			t.Errorf("stat after removal: %v %v", after, err)
		}
		// A new server may take the freed name.
		m.send(ann(registry.MDNS, "d.local", "Share", "d.local", "192.168.1.4:1"))
		synctest.Wait()
		if got := names(t, nb); !slices.Contains(got, "Share (disctest)") {
			t.Errorf("freed name not reused: %v", got)
		}
		// Names are made safe as path elements: control characters go, slashes become underscores.
		m.send(ann(registry.MDNS, "e", "a/b\x00c", "e.local", "192.168.1.5:1"))
		m.send(ann(registry.MDNS, "f", "", "", "192.168.1.6:1"))
		synctest.Wait()
		got := names(t, nb)
		for _, w := range []string{"a_bc (disctest)", "192.168.1.6 (disctest)"} {
			if !slices.Contains(got, w) {
				t.Errorf("entries %v lack %q", got, w)
			}
		}
	})
}

func TestExpiryAndTTLLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m}, WithTTLLimits(10*time.Second, time.Minute))
		short := ann(registry.MDNS, "short", "Short", "s.local", "192.168.1.1:1")
		short.Expires = time.Now().Add(time.Second) // raised to the 10s floor
		long := ann(registry.MDNS, "long", "Long", "l.local", "192.168.1.2:1")
		long.Expires = time.Now().Add(time.Hour) // capped at 1 minute
		forever := ann(registry.MDNS, "forever", "Forever", "f.local", "192.168.1.3:1")
		m.send(short)
		m.send(long)
		m.send(forever)
		synctest.Wait()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if got := len(names(t, nb)); got != 3 {
			t.Fatalf("%d entries at 5s, want 3", got)
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if got := names(t, nb); !slices.Equal(got, []string{"Forever (disctest)", "Long (disctest)"}) {
			t.Errorf("at 11s: %v", got)
		}
		time.Sleep(50 * time.Second)
		synctest.Wait()
		if got := names(t, nb); !slices.Equal(got, []string{"Forever (disctest)"}) {
			t.Errorf("at 61s: %v", got)
		}
		// A refresh pushes the expiry out.
		long.Expires = time.Now().Add(30 * time.Second)
		m.send(long)
		synctest.Wait()
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if got := len(names(t, nb)); got != 2 {
			t.Errorf("refreshed server expired early: %d entries", got)
		}
	})
}

func TestLazyOpenThroughNeighbourhood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m}, WithOpenOptions(testOpt("one"), otherOpt("skipped")))
		a := ann(registry.MDNS, "id1", "Music", "nas.local", "192.168.1.20:2049")
		m.send(a)
		synctest.Wait()
		const entry = "Music (disctest)"
		u := "disctest://nas.local:2049/"
		resetFake(t, u)
		info, err := nb.Stat(entry)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode() != fs.ModeDir|0o555 || info.Name() != entry {
			t.Errorf("entry info = %v %v %q", info.Mode(), info.IsDir(), info.Name())
		}
		if opens(u) != 0 {
			t.Fatal("Stat of an entry connected")
		}
		si, ok := info.Sys().(*ServerInfo)
		if !ok || si.Name != "Music" || si.Kind != testKind {
			t.Errorf("Sys = %#v", info.Sys())
		}
		id, ok := info.(fs.IdentityInfo)
		if !ok || id.FileID() != testKind+":"+si.ID || id.Version() != "1" {
			t.Errorf("identity = %v, %v", id, ok)
		}
		if !info.ModTime().Equal(time.Now()) {
			t.Errorf("ModTime = %v, want first-seen time %v", info.ModTime(), time.Now())
		}
		got, err := fs.ReadFile(nb, entry+"/hello.txt")
		if err != nil || string(got) != "hello from 192.168.1.20\n" {
			t.Fatalf("ReadFile = %q, %v", got, err)
		}
		if _, err := fs.ReadFile(nb, entry+"/hello.txt"); err != nil {
			t.Fatal(err)
		}
		if err := fs.WalkDir(nb, entry+"/Albums", func(string, gofs.DirEntry, error) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if n := opens(u); n != 1 {
			t.Errorf("server connected %d times, want once", n)
		}
		if got, _ := fakeOpts.Load().([]string); !slices.Equal(got, []string{"one"}) {
			t.Errorf("open options seen by the server = %v, want only the one for its kind", got)
		}
		// Errors name the neighbourhood path.
		_, err = fs.ReadFile(nb, entry+"/missing.txt")
		var pe *fs.PathError
		if !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &pe) || pe.Path != entry+"/missing.txt" {
			t.Errorf("missing file error = %v", err)
		}
		// Open of the entry itself is the server root, with the entry's FileInfo.
		f, err := nb.OpenContext(context.Background(), entry)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := f.Stat()
		ents, err := f.ReadDirContext(context.Background(), -1)
		_ = f.Close()
		if err != nil || st.Name() != entry || len(ents) != 2 {
			t.Errorf("entry dir: stat %q, %d entries, %v", st.Name(), len(ents), err)
		}
		// The server value from the table is the same connection.
		s := nb.b.tbl.lookup(entry)
		if !s.Supported() || s.Type() != testKind {
			t.Errorf("Supported = %v, Type = %q", s.Supported(), s.Type())
		}
		if b, err := s.ReadFile("hello.txt"); err != nil || len(b) == 0 || opens(u) != 1 {
			t.Errorf("Server.ReadFile = %q, %v (opens %d)", b, err, opens(u))
		}
		// Close closes the connection and fails later operations.
		if err := nb.Close(); err != nil {
			t.Fatal(err)
		}
		if closes(u) != 1 {
			t.Errorf("server closed %d times, want 1", closes(u))
		}
		if _, err := nb.ReadDir("."); !errors.Is(err, fs.ErrClosed) {
			t.Errorf("ReadDir after Close = %v", err)
		}
		if err := nb.Close(); err != nil {
			t.Errorf("second Close = %v", err)
		}
	})
}

func TestInheritedCredentialsAndLogger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		prov := fs.StaticCredentials(fs.Credentials{Username: "u", Password: "p"})
		lg := slog.New(slog.NewTextHandler(io.Discard, nil))
		nb := browse(t, []*fakeBackend{m}, fs.WithCredentials(prov), WithDiscoveredCredentials(), fs.WithLogger(lg))
		m.send(ann(registry.MDNS, "x", "Cred", "cred.local", "192.168.1.30:1"))
		synctest.Wait()
		if _, err := fs.ReadFile(nb, "Cred (disctest)/hello.txt"); err != nil {
			t.Fatal(err)
		}
		if p, ok := fakeCreds.Load().(*fs.CredentialsProvider); !ok || *p == nil {
			t.Error("the server did not inherit the credentials provider")
		}
		if l, _ := fakeLog.Load().(*slog.Logger); l != lg {
			t.Error("the server did not inherit the logger")
		}
	})
}

// loginHost is a fake server that refuses anonymous access: its opener asks
// the credentials provider.
const loginHost = "192.168.1.66"

// dyingAddr and flakyAddr are fake servers whose first connection is bad.
// Servers are opened by address, so the fakes are told apart by it.
const (
	dyingAddr = "192.168.1.77"
	flakyAddr = "192.168.1.78"
	stallAddr = "192.168.1.79" // takes credentials, then stalls
)

func TestNoCredentialsWithoutOptIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		var calls atomic.Int32
		prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			calls.Add(1)
			return fs.Credentials{Username: "u", Password: "p"}, nil
		})
		nb := browse(t, []*fakeBackend{m}, fs.WithCredentials(prov))
		m.send(ann(registry.MDNS, "x", "Rogue", "login.local", loginHost+":1"))
		synctest.Wait()
		_ = gofs.WalkDir(nb, ".", func(string, gofs.DirEntry, error) error { return nil })
		if n := calls.Load(); n != 0 {
			t.Errorf("provider called %d times by a neighbourhood walk, want 0", n)
		}
	})
}

func TestCredentialRequestNamesDiscoveredServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		var got fs.CredentialRequest
		prov := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
			got = req
			return fs.Credentials{Username: "u", Password: "p"}, nil
		})
		nb := browse(t, []*fakeBackend{m}, fs.WithCredentials(prov), WithDiscoveredCredentials())
		m.send(ann(registry.MDNS, "x", "Rogue", "login.local", loginHost+":1"))
		synctest.Wait()
		if _, err := fs.ReadFile(nb, "Rogue (disctest)/hello.txt"); err != nil {
			t.Fatal(err)
		}
		if got.Source != "mdns" || got.Name != "Rogue" || got.URL == nil || got.URL.Hostname() != "login.local" {
			t.Errorf("request = %+v", got)
		}
	})
}

func TestAnnouncementCannotRedirectKnownServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, n := newFakeBackend(registry.MDNS), newFakeBackend(registry.NetBIOS)
		nb := browse(t, []*fakeBackend{m, n})
		nbA := ann(registry.NetBIOS, "NAS@192.168.1.20", "NAS", "NAS", "192.168.1.20:445")
		n.send(nbA)
		synctest.Wait()
		evil := ann(registry.MDNS, "nas._smb._tcp.local.", "NAS", "nas.evil.local", "192.168.1.66:445")
		evil.Attrs = map[string]string{"u": "admin"}
		evil.User = "admin"
		m.send(evil)
		synctest.Wait()
		servers, _ := nb.b.tbl.snapshot()
		if len(servers) != 2 {
			t.Fatalf("%d servers, want the trusted one and the rogue one apart", len(servers))
		}
		if got, want := servers[0].URL().String(), "disctest://192.168.1.20:445/"; got != want {
			t.Errorf("trusted URL = %q, want %q", got, want)
		}
	})
}

func TestSharedAddressCannotChangeURL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, n := newFakeBackend(registry.MDNS), newFakeBackend(registry.NetBIOS)
		nb := browse(t, []*fakeBackend{m, n})
		n.send(ann(registry.NetBIOS, "NAS@192.168.1.20", "NAS", "NAS", "192.168.1.20:445"))
		synctest.Wait()
		// Same address, so it merges, but it must not set the user or host.
		o := ann(registry.MDNS, "x", "NAS", "other.local", "192.168.1.20:445")
		o.User = "admin"
		m.send(o)
		synctest.Wait()
		servers, _ := nb.b.tbl.snapshot()
		if len(servers) != 1 {
			t.Fatalf("%d servers, want 1", len(servers))
		}
		if got, want := servers[0].URL().String(), "disctest://192.168.1.20:445/"; got != want {
			t.Errorf("URL = %q, want %q", got, want)
		}
	})
}

func TestUnsupportedKind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		a := ann(registry.MDNS, "x", "Windows PC", "pc.local", "192.168.1.40:445")
		a.Kind = "nokind"
		m.send(a)
		synctest.Wait()
		entry := "Windows PC (nokind)"
		info, err := nb.Stat(entry)
		if err != nil || !info.IsDir() {
			t.Fatalf("Stat of an unsupported entry: %v %v", info, err)
		}
		s := nb.b.tbl.lookup(entry)
		if s.Supported() {
			t.Error("Supported() = true for an unregistered kind")
		}
		checks := map[string]func() error{
			"ReadDir":  func() error { _, err := nb.ReadDir(entry); return err },
			"ReadFile": func() error { _, err := nb.ReadFile(entry + "/a"); return err },
			"Stat":     func() error { _, err := nb.Stat(entry + "/a"); return err },
			"Open":     func() error { _, err := nb.Open(entry + "/a"); return err },
			"Server":   func() error { _, err := s.ReadDir("."); return err },
		}
		for name, fn := range checks {
			err := fn()
			var pe *fs.PathError
			if !errors.Is(err, errors.ErrUnsupported) || !errors.As(err, &pe) {
				t.Errorf("%s = %v, want a *PathError wrapping ErrUnsupported", name, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Errorf("Close = %v", err)
		}
	})
}

func TestFailedConnectIsNotCached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetFake(t, "disctest://broken.local:1/")
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "Broken", "broken.local", "192.168.1.50:1"))
		synctest.Wait()
		for range 2 {
			if _, err := nb.ReadDir("Broken (disctest)"); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("ReadDir = %v, want the opener's error", err)
			}
		}
		if n := opens("disctest://broken.local:1/"); n != 2 {
			t.Errorf("%d connection attempts, want 2 (failures are not cached)", n)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := nb.ReadDirContext(ctx, "."); !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled ReadDir = %v", err)
		}
	})
}

func TestConcurrentFirstUseConnectsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetFake(t, "disctest://busy.local:1/")
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "Busy", "busy.local", "192.168.1.60:1"))
		synctest.Wait()
		errc := make(chan error, 8)
		for range 8 {
			go func() {
				_, err := nb.ReadFile("Busy (disctest)/hello.txt")
				errc <- err
			}()
		}
		for range 8 {
			if err := <-errc; err != nil {
				t.Error(err)
			}
		}
		if n := opens("disctest://busy.local:1/"); n != 1 {
			t.Errorf("%d connections, want 1", n)
		}
	})
}

func TestFSTest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "1", "Alpha", "alpha.local", "192.168.1.71:1"))
		m.send(ann(registry.MDNS, "2", "Beta", "beta.local", "192.168.1.72:1"))
		synctest.Wait()
		if err := fstest.TestFS(nb, "Alpha (disctest)/hello.txt", "Beta (disctest)/Albums/b/c.flac"); err != nil {
			t.Error(err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			nb := browse(t, []*fakeBackend{newFakeBackend(registry.MDNS)})
			if err := fstest.TestFS(nb); err != nil {
				t.Error(err)
			}
		})
	})
}

func TestPathErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nb := browse(t, []*fakeBackend{newFakeBackend(registry.MDNS)})
		for _, name := range []string{"/abs", "a/../b", "", "x/"} {
			if _, err := nb.Stat(name); !errors.Is(err, fs.ErrInvalid) {
				t.Errorf("Stat(%q) = %v, want ErrInvalid", name, err)
			}
		}
		for _, name := range []string{"nothing here", "nothing/a"} {
			if _, err := nb.Stat(name); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Stat(%q) = %v, want ErrNotExist", name, err)
			}
		}
		if _, err := nb.ReadFile("."); err == nil {
			t.Error("ReadFile of the root succeeded")
		}
		root, err := nb.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		rf := root.(fs.File)
		if _, err := rf.Read(make([]byte, 1)); err == nil {
			t.Error("Read on a directory succeeded")
		}
		if _, err := rf.ReadAtContext(context.Background(), nil, 0); err == nil {
			t.Error("ReadAt on a directory succeeded")
		}
		if _, err := rf.SeekContext(context.Background(), 0, 0); err == nil {
			t.Error("Seek on a directory succeeded")
		}
		if _, err := rf.ReadDirContext(context.Background(), 1); !errors.Is(err, io.EOF) {
			t.Errorf("ReadDir(1) on an empty root = %v, want EOF", err)
		}
		_ = rf.Close()
		if err := rf.Close(); !errors.Is(err, fs.ErrClosed) {
			t.Errorf("second Close = %v", err)
		}
		if _, err := rf.Stat(); !errors.Is(err, fs.ErrClosed) {
			t.Errorf("Stat after Close = %v", err)
		}
		if nb.Type() != "discover" {
			t.Errorf("Type = %q", nb.Type())
		}
	})
}

func TestServersAndScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		m.send(ann(registry.MDNS, "1", "B", "b.local", "192.168.1.2:1"))
		m.send(ann(registry.MDNS, "2", "A", "a.local", "192.168.1.1:1"))
		servers, err := Scan(context.Background(), 5*time.Second, withBackends(m))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range servers {
			got = append(got, s.Info().Name)
		}
		if !slices.Equal(got, []string{"A", "B"}) {
			t.Errorf("Scan = %v, want [A B] sorted", got)
		}
		for _, s := range servers {
			_ = s.Close()
		}
	})
	t.Run("live and early break", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := newFakeBackend(registry.MDNS)
			m.send(ann(registry.MDNS, "1", "First", "f.local", "192.168.1.1:1"))
			go func() {
				time.Sleep(time.Second)
				m.send(ann(registry.MDNS, "2", "Second", "s.local", "192.168.1.2:1"))
			}()
			var got []string
			for s, err := range Servers(context.Background(), withBackends(m)) {
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, s.Info().Name)
				if len(got) == 2 {
					break
				}
			}
			if !slices.Equal(got, []string{"First", "Second"}) {
				t.Errorf("Servers yielded %v", got)
			}
			// The bubble ends only when every goroutine has returned: no leak after break.
		})
	})
	t.Run("context ends the sequence", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			for s, err := range Servers(ctx, withBackends(newFakeBackend(registry.MDNS))) {
				t.Errorf("yielded %v, %v from an empty network", s, err)
			}
		})
	})
}

func TestBackendFailure(t *testing.T) {
	boom := errors.New("no usable interface")
	t.Run("servers report when every source failed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newFakeBackend(registry.MDNS)
			b.err = boom
			var gotErr error
			for _, err := range Servers(context.Background(), withBackends(b)) {
				gotErr = err
			}
			if !errors.Is(gotErr, boom) {
				t.Errorf("Servers error = %v, want %v", gotErr, boom)
			}
			if _, err := Scan(context.Background(), time.Minute, withBackends(b)); !errors.Is(err, boom) {
				t.Errorf("Scan error = %v, want %v", err, boom)
			}
		})
	})
	t.Run("one failed source leaves the others", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			bad, good := newFakeBackend(registry.SSDP), newFakeBackend(registry.MDNS)
			bad.err = boom
			nb := browse(t, []*fakeBackend{bad, good})
			good.send(ann(registry.MDNS, "1", "Ok", "ok.local", "192.168.1.1:1"))
			synctest.Wait()
			if got := names(t, nb); len(got) != 1 {
				t.Errorf("entries = %v", got)
			}
		})
	})
}

func TestOptions(t *testing.T) {
	t.Parallel()
	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		o, _, err := settings(nil)
		if err != nil {
			t.Fatal(err)
		}
		if o.ScanInterval != DefaultScanInterval || o.MaxTTL != DefaultMaxTTL || o.MaxServers != DefaultMaxServers || !slices.Contains(o.Sources, MDNS) {
			t.Errorf("defaults = %+v", o)
		}
	})
	t.Run("applied in order", func(t *testing.T) {
		t.Parallel()
		o, _, err := settings([]fs.OpenOption{
			WithSources(MDNS), WithKinds("NFS", "smb"), WithInterfaces("en0"), WithScanInterval(10 * time.Second),
			WithTTLLimits(5*time.Second, time.Minute), WithTTLLimits(0, 2*time.Minute), WithMaxServers(5),
			WithOpenOptions(testOpt("a")), WithOpenOptions(testOpt("b")), WithMaxServers(7), nil, Option(nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(o.Sources, []Source{MDNS}) || !slices.Equal(o.Kinds, []string{"nfs", "smb"}) || !slices.Equal(o.Interfaces, []string{"en0"}) ||
			o.ScanInterval != 10*time.Second || o.MinTTL != 5*time.Second || o.MaxTTL != 2*time.Minute || o.MaxServers != 7 || len(o.OpenOptions) != 2 {
			t.Errorf("options = %+v", o)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		bad := map[string][]fs.OpenOption{
			"unknown source":   {WithSources("carrier-pigeon")},
			"short interval":   {WithScanInterval(time.Millisecond)},
			"long interval":    {WithScanInterval(24 * time.Hour)},
			"min above max":    {WithTTLLimits(time.Hour, time.Minute)},
			"negative max":     {WithMaxServers(-1)},
			"too many servers": {WithMaxServers(1 << 20)},
			"foreign option":   {testOpt("x")},
		}
		for name, opts := range bad {
			if _, _, err := settings(opts); err == nil {
				t.Errorf("%s: no error", name)
			}
		}
		if _, _, err := settings([]fs.OpenOption{testOpt("x")}); !errors.Is(err, fs.ErrOptionKind) {
			t.Errorf("foreign option error = %v, want ErrOptionKind", err)
		}
		if _, err := Open(context.Background(), WithMaxServers(-1)); err == nil {
			t.Error("Open accepted invalid options")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Open(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Open with a done context = %v", err)
		}
	})
	t.Run("registered backends", func(t *testing.T) {
		t.Parallel()
		o, _, err := settings([]fs.OpenOption{WithSources(MDNS)})
		if err != nil {
			t.Fatal(err)
		}
		bs := newBackends(o, logxNone)
		if len(bs) != 1 || bs[0].Source() != registry.MDNS {
			t.Errorf("backends = %v", bs)
		}
	})
}

func TestMaxServersAndSanitizing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m}, WithMaxServers(2), WithKinds(testKind))
		for i, host := range []string{"a", "b", "c"} {
			m.send(ann(registry.MDNS, host, host, host+".local", "192.168.1."+string(rune('1'+i))+":1"))
		}
		other := ann(registry.MDNS, "o", "Other", "o.local", "192.168.1.9:1")
		other.Kind = "smb"
		m.send(other) // filtered by kind
		synctest.Wait()
		if got := names(t, nb); len(got) != 2 {
			t.Errorf("entries = %v, want 2 under the limit", got)
		}
	})
	t.Run("hostile fields", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := newFakeBackend(registry.MDNS)
			nb := browse(t, []*fakeBackend{m})
			evil := ann(registry.MDNS, "evil", "Ev\x1b[31mil\n"+strings.Repeat("é", 300), "bad host!.local", "")
			evil.Addrs = []netip.AddrPort{
				netip.MustParseAddrPort("127.0.0.1:80"), netip.MustParseAddrPort("0.0.0.0:80"), netip.MustParseAddrPort("224.0.0.1:80"),
				netip.MustParseAddrPort("192.168.1.66:80"), netip.MustParseAddrPort("192.168.1.66:80"), {},
			}
			evil.Path = "/a/../../etc"
			evil.User = "root@evil.example"
			evil.Domain = "do main"
			evil.Attrs = map[string]string{"p": "secret", "ok": "1", "": "x"}
			m.send(evil)
			noAddr := ann(registry.MDNS, "none", "Nowhere", "", "")
			m.send(noAddr)
			synctest.Wait()
			servers, _ := nb.b.tbl.snapshot()
			if len(servers) != 1 {
				t.Fatalf("%d servers, want 1", len(servers))
			}
			i := servers[0].Info()
			if i.Host != "" || i.Path != "" || i.User != "" || i.Domain != "" || len(i.Addrs) != 1 || i.Attrs["p"] != "" || i.Attrs["ok"] != "1" || len(i.Attrs) != 1 {
				t.Errorf("unsanitised info: %+v", i)
			}
			if strings.ContainsAny(i.Name, "\x1b\n") || len(i.Name) > maxNameBytes {
				t.Errorf("name %q not cleaned", i.Name)
			}
			if got := servers[0].URL().String(); got != "disctest://192.168.1.66:80/" {
				t.Errorf("URL = %q", got)
			}
		})
	})
}

func TestInfoSnapshotsAreIndependent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		a := ann(registry.MDNS, "1", "S", "s.local", "192.168.1.1:1")
		a.User = "bob"
		a.Attrs = map[string]string{"k": "v"}
		m.send(a)
		synctest.Wait()
		s := nb.b.tbl.lookup("S (disctest)")
		i := s.Info()
		i.Attrs["k"] = "changed"
		i.Addrs[0] = netip.AddrPort{}
		u := s.URL()
		u.Host = "elsewhere"
		u.User = nil
		if got := s.Info(); got.Attrs["k"] != "v" || !got.Addrs[0].IsValid() {
			t.Errorf("Info shares state: %+v", got)
		}
		if got := s.URL(); got.Host != "s.local:1" || got.User.Username() != "bob" {
			t.Errorf("URL shares state: %v", got)
		}
	})
}

func TestValidHost(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want string
	}{
		{in: "nas.local.", want: "nas.local"},
		{in: "NAS", want: "NAS"},
		{in: "nas2", want: "nas2"},
		{in: "media-server.home.arpa", want: "media-server.home.arpa"},
		{in: "", want: ""},
		{in: "bad host", want: ""},
		{in: "a..b", want: ""},
		{in: "localhost", want: ""},
		{in: "LOCALHOST.", want: ""},
		{in: "x.localhost", want: ""},
		{in: "127.0.0.1", want: ""},
		{in: "169.254.169.254", want: ""},
		{in: "2130706433", want: ""},
		{in: "127.1", want: ""},
		{in: "0x7f.1", want: ""},
		{in: "0x7F000001", want: ""},
		{in: "10.0.0.010", want: ""},
	}
	for _, tt := range tests {
		if got := validHost(tt.in); got != tt.want {
			t.Errorf("validHost(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestBareNameIsNotPinnedAsHost(t *testing.T) {
	tests := []struct {
		name string
		src  registry.Source
		host string
		want string
	}{
		{"netbios", registry.NetBIOS, "NAS", "disctest://192.168.1.20:445/"},
		{"wsd", registry.WSD, "NAS", "disctest://192.168.1.20:445/"},
		{"mdns local", registry.MDNS, "nas.local", "disctest://nas.local:445/"},
		{"mdns not local", registry.MDNS, "nas.example.com", "disctest://192.168.1.20:445/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newFakeBackend(tt.src)
				nb := browse(t, []*fakeBackend{b})
				b.send(ann(tt.src, "x", "NAS", tt.host, "192.168.1.20:445"))
				synctest.Wait()
				servers, _ := nb.b.tbl.snapshot()
				if len(servers) != 1 {
					t.Fatalf("%d servers, want 1", len(servers))
				}
				if got := servers[0].URL().String(); got != tt.want {
					t.Errorf("URL = %q, want %q", got, tt.want)
				}
			})
		})
	}
}

func TestDeadFileSystemIsOpenedAgain(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		wantOpens int
		wantErr   bool
	}{
		{"closed", dyingAddr, 2, false},
		{"other error keeps the connection", flakyAddr, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newFakeBackend(registry.MDNS)
				nb := browse(t, []*fakeBackend{m})
				m.send(ann(registry.MDNS, "x", "Dead "+tt.name, tt.host+".local", tt.host+":1"))
				synctest.Wait()
				servers, _ := nb.b.tbl.snapshot()
				s := servers[0]
				resetFake(t, s.URL().String())
				if _, err := s.ReadFile("hello.txt"); err == nil {
					t.Fatal("the first read succeeded on a dead file system")
				}
				_, err := s.ReadFile("hello.txt")
				if (err != nil) != tt.wantErr {
					t.Errorf("second read error = %v, want error %v", err, tt.wantErr)
				}
				if n := opens(s.URL().String()); n != tt.wantOpens {
					t.Errorf("%d opens, want %d", n, tt.wantOpens)
				}
				if got := len(nb.b.tbl.openedServers()); got != 1 {
					t.Errorf("%d opened servers, want 1", got)
				}
			})
		})
	}
}

func TestMDNSServerKeepsNameAndConnectsToObservedAddress(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		addr     string
		wantURL  string
		wantAddr string // the fs.WithAddress the opener sees
	}{
		{"ipv4", "nas.local", "10.0.0.5:445", "disctest://nas.local:445/", "10.0.0.5"},
		{"ipv6", "nas.local", "[2001:db8::5]:445", "disctest://nas.local:445/", "2001:db8::5"},
		{"ipv6 zone", "nas.local", "[fe80::5%eth0]:445", "disctest://nas.local:445/", "fe80::5%eth0"},
		{"no address keeps the name", "nas.local", "", "disctest://nas.local/", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newFakeBackend(registry.MDNS)
				nb := browse(t, []*fakeBackend{m})
				m.send(ann(registry.MDNS, "x", "NAS", tt.host, tt.addr))
				synctest.Wait()
				servers, _ := nb.b.tbl.snapshot()
				if len(servers) != 1 {
					t.Fatalf("%d servers, want 1", len(servers))
				}
				s := servers[0]
				if got := s.URL().String(); got != tt.wantURL {
					t.Errorf("URL = %q, want %q", got, tt.wantURL)
				}
				if got := s.Info().Host; got != tt.host {
					t.Errorf("Info.Host = %q, want %q", got, tt.host)
				}
				if _, err := s.Stat("hello.txt"); err != nil {
					t.Fatal(err)
				}
				fakeMu.Lock()
				got := fakeAddrs[s.URL().String()]
				fakeMu.Unlock()
				if got.IsValid() != (tt.wantAddr != "") || (tt.wantAddr != "" && got.String() != tt.wantAddr) {
					t.Errorf("WithAddress = %v, want %q", got, tt.wantAddr)
				}
			})
		})
	}
}

func TestNetBIOSServerKeepsAddressURL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newFakeBackend(registry.NetBIOS)
		nb := browse(t, []*fakeBackend{n})
		n.send(ann(registry.NetBIOS, "x", "NAS", "NAS", "192.168.1.20:445"))
		synctest.Wait()
		servers, _ := nb.b.tbl.snapshot()
		if got := servers[0].URL().String(); got != "disctest://192.168.1.20:445/" {
			t.Errorf("URL = %q, want the address", got)
		}
	})
}

func TestLaterAddressDoesNotMoveConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "NAS", "nas.local", "10.0.0.5:445"))
		synctest.Wait()
		m.send(ann(registry.MDNS, "x", "NAS", "nas.local", "10.0.0.66:445"))
		synctest.Wait()
		if got := nb.b.tbl.lookup("NAS (disctest)").pinnedAddr().String(); got != "10.0.0.5" {
			t.Errorf("pinned address = %s, want the first observed", got)
		}
	})
}

func TestFailedOpensBackOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "Broken", "refuse.local", "192.168.1.50:7"))
		synctest.Wait()
		s := nb.b.tbl.lookup("Broken (disctest)")
		const u = "disctest://refuse.local:7/"
		resetFake(t, u)
		for range 20 {
			_, err := s.Stat("x")
			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("Stat = %v, want the opener's error", err)
			}
		}
		if n := opens(u); n != maxFailedOpens {
			t.Errorf("%d opens after 20 operations, want %d", n, maxFailedOpens)
		}
		_, err := s.Stat("x")
		if err == nil || !strings.Contains(err.Error(), "retry later") {
			t.Errorf("Stat = %v, want a retry-later error", err)
		}
		time.Sleep(failedOpenWindow + time.Second)
		_, _ = s.Stat("x")
		if n := opens(u); n != maxFailedOpens+1 {
			t.Errorf("%d opens after the window, want %d", n, maxFailedOpens+1)
		}
	})
}

func TestCancelledOpenIsNotAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "Slow", "slow.local", "192.168.1.61:7"))
		synctest.Wait()
		s := nb.b.tbl.lookup("Slow (disctest)")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for range 10 {
			_, _ = s.StatContext(ctx, "hello.txt")
		}
		if _, err := s.Stat("hello.txt"); err != nil {
			t.Errorf("Stat after cancelled attempts = %v", err)
		}
	})
}

func TestCancelledOpenAfterCredentialsCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		var calls atomic.Int32
		prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			calls.Add(1)
			return fs.Credentials{Username: "u", Password: "p"}, nil
		})
		nb := browse(t, []*fakeBackend{m}, fs.WithCredentials(prov), WithDiscoveredCredentials())
		m.send(ann(registry.MDNS, "x", "Stall", "stall.local", stallAddr+":1"))
		synctest.Wait()
		s := nb.b.tbl.lookup("Stall (disctest)")
		const u = "disctest://stall.local:1/"
		resetFake(t, u)
		for range maxFailedOpens {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, err := s.StatContext(ctx, "x")
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Stat = %v, want the deadline", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := s.StatContext(ctx, "x")
		if err == nil || !strings.Contains(err.Error(), "retry later") {
			t.Errorf("Stat = %v, want a retry-later error", err)
		}
		if n := opens(u); n != maxFailedOpens {
			t.Errorf("%d opens, want %d", n, maxFailedOpens)
		}
		if n := calls.Load(); n != maxFailedOpens {
			t.Errorf("provider called %d times, want %d", n, maxFailedOpens)
		}
	})
}

// TestCancelledOpensDoNotBackOff checks that opens the caller cancels (the
// user navigated away) never count toward the backoff, even after
// credentials were handed out, so they cannot lock out a good server.
func TestCancelledOpensDoNotBackOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		prov := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
			return fs.Credentials{Username: "u", Password: "p"}, nil
		})
		nb := browse(t, []*fakeBackend{m}, fs.WithCredentials(prov), WithDiscoveredCredentials())
		m.send(ann(registry.MDNS, "x", "Stall2", "stall2.local", stallAddr+":1"))
		synctest.Wait()
		s := nb.b.tbl.lookup("Stall2 (disctest)")
		const u = "disctest://stall2.local:1/"
		resetFake(t, u)
		for range maxFailedOpens + 2 {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(time.Second, cancel)
			_, err := s.StatContext(ctx, "x")
			cancel()
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Stat = %v, want the cancellation", err)
			}
		}
		if n := opens(u); n != maxFailedOpens+2 {
			t.Errorf("%d opens, want %d: a cancel was counted", n, maxFailedOpens+2)
		}
	})
}

func TestSuccessfulOpenClearsFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "Flaky", "flaky.local", "192.168.1.62:7"))
		synctest.Wait()
		s := nb.b.tbl.lookup("Flaky (disctest)")
		s.failed = []time.Time{time.Now(), time.Now()}
		if _, err := s.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if len(s.failed) != 0 {
			t.Errorf("%d failures remembered after a success", len(s.failed))
		}
	})
}

func TestPromptNamesAreFixedByFirstObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		nb := browse(t, []*fakeBackend{m})
		m.send(ann(registry.MDNS, "x", "Family NAS", "nas.local", "192.168.1.20:1"))
		synctest.Wait()
		s := nb.b.tbl.lookup("Family NAS (disctest)")
		if s == nil {
			t.Fatal("server not found")
		}
		m.send(ann(registry.MDNS, "x", "Bank Login", "nas.local", "192.168.1.20:1"))
		synctest.Wait()
		var got fs.TrustRequest
		h := fs.NewHelper(fs.Helper{Trust: func(_ context.Context, req fs.TrustRequest) (bool, error) {
			got = req
			return true, nil
		}})
		p := s.provider(h, false)
		if _, err := p.(fs.TrustProvider).Trust(context.Background(), fs.TrustRequest{}); err != nil {
			t.Fatal(err)
		}
		if got.Name != "Family NAS" {
			t.Errorf("TrustRequest.Name = %q, want the first observation's name", got.Name)
		}
	})
}
