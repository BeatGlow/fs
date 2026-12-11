package v4_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	v4 "github.com/BeatGlow/fs/nfs/internal/v4"
	"github.com/BeatGlow/fs/nfs/internal/v4/fakeserver"
)

// sparse is a file with a long run of zeros, which nfstest reports as a hole.
func sparse() []byte {
	return append(append([]byte("head"), make([]byte, 3000)...), []byte("tail")...)
}

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"hello.txt":  {Data: []byte("hello, world\n")},
		"sparse.bin": {Data: sparse()},
		"empty":      {Data: nil},
		"dir/a":      {Data: []byte("a")},
	}
}

func cfgFor(dial func() (net.Conn, error)) proto.Config {
	return proto.Config{
		Addr: "fake:2049", Export: "/export", UID: 1000, GID: 1000,
		CallTimeout: 5 * time.Second, RetryTimeout: 10 * time.Second,
		Dialer: func(context.Context, string, string) (net.Conn, error) { return dial() },
	}
}

func dialSrv(t *testing.T, srv *nfstest.Server, version string, mod func(*proto.Config)) (*v4.Client, error) {
	t.Helper()
	cfg := cfgFor(srv.Dial)
	if mod != nil {
		mod(&cfg)
	}
	b, err := v4.Dial(t.Context(), cfg, version)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = b.Close(context.Background()) })
	return b.(*v4.Client), nil
}

func mustDial(t *testing.T, srv *nfstest.Server, version string, mod func(*proto.Config)) *v4.Client {
	t.Helper()
	c, err := dialSrv(t, srv, version, mod)
	if err != nil {
		t.Fatalf("Dial(%s): %v", version, err)
	}
	return c
}

func TestDialNegotiation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		minors  []uint32
		version string
		wantErr bool
	}{
		{"0-only server, 4.2", []uint32{0}, "4.2", true},
		{"0-only server, 4.1", []uint32{0}, "4.1", true},
		{"0-only server, 4.0", []uint32{0}, "4.0", false},
		{"0-and-1 server, 4.2", []uint32{0, 1}, "4.2", true},
		{"0-and-1 server, 4.1", []uint32{0, 1}, "4.1", false},
		{"full server, 4.2", []uint32{0, 1, 2}, "4.2", false},
		{"full server, 4.1", []uint32{0, 1, 2}, "4.1", false},
		{"full server, 4.0", []uint32{0, 1, 2}, "4.0", false},
		{"1-and-2 server, 4.0", []uint32{1, 2}, "4.0", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{MinorVersions: tt.minors})
			c, err := dialSrv(t, srv, tt.version, nil)
			if tt.wantErr {
				if !errors.Is(err, proto.ErrVersionUnsupported) {
					t.Fatalf("Dial error = %v, want ErrVersionUnsupported", err)
				}
				if st := srv.Stats(); st.Clients != 0 || st.Sessions != 0 {
					t.Errorf("failed Dial left %d clients, %d sessions on the server", st.Clients, st.Sessions)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Version() != tt.version {
				t.Errorf("Version() = %q, want %q", c.Version(), tt.version)
			}
		})
	}
}

func TestDialFallbackChain(t *testing.T) {
	t.Parallel()
	// The caller (nfs.Dial) walks 4.2, 4.1, 4.0 and takes the first that works.
	for _, minors := range [][]uint32{{0}, {0, 1}, {0, 1, 2}} {
		t.Run(fmt.Sprint(minors), func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{MinorVersions: minors})
			var got string
			for _, v := range []string{"4.2", "4.1", "4.0"} {
				c, err := dialSrv(t, srv, v, nil)
				if errors.Is(err, proto.ErrVersionUnsupported) {
					continue
				}
				if err != nil {
					t.Fatalf("Dial(%s): %v", v, err)
				}
				got = c.Version()
				break
			}
			if want := fmt.Sprintf("4.%d", minors[len(minors)-1]); got != want {
				t.Errorf("negotiated %q, want %q", got, want)
			}
		})
	}
}

func TestDialRejectedMinorVersion(t *testing.T) {
	t.Parallel()
	faults := new(nfstest.Faults)
	faults.RejectMinor(2, 1)
	srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
	if _, err := dialSrv(t, srv, "4.2", nil); !errors.Is(err, proto.ErrVersionUnsupported) {
		t.Errorf("Dial error = %v, want ErrVersionUnsupported", err)
	}
}

func TestDialProgMismatchWithSession(t *testing.T) {
	t.Parallel()
	s := &fakeserver.Server{Accept: fakeserver.AcceptProgMismatch}
	_, err := v4.Dial(t.Context(), cfgFor(func() (net.Conn, error) { return s.Conn(), nil }), "4.1")
	if !errors.Is(err, proto.ErrVersionUnsupported) {
		t.Errorf("Dial error = %v, want ErrVersionUnsupported", err)
	}
}

func TestSessionClientBehaviour(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.1", "4.2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), nil)
			c, err := v4.Dial(t.Context(), cfgFor(srv.Dial), version)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			root, _ := c.Root(ctx)
			ents, err := c.LookupPath(ctx, root.Handle, []string{"dir", "a"})
			if err != nil || len(ents) != 2 {
				t.Fatalf("LookupPath = %v, %v", ents, err)
			}
			data, eof, err := c.Read(ctx, ents[1].Handle, 0, 100)
			if err != nil || string(data) != "a" || !eof {
				t.Errorf("Read = %q, %v, %v", data, eof, err)
			}
			list, _, _, err := c.ReadDir(ctx, root.Handle, 0, [8]byte{}, 4096)
			if err != nil || len(list) != 4 {
				t.Errorf("ReadDir = %d entries, %v", len(list), err)
			}
			st := srv.Stats()
			if st.Clients != 1 || st.Sessions != 1 {
				t.Errorf("server holds %d clients and %d sessions, want 1 and 1", st.Clients, st.Sessions)
			}
			if st.Ops[nfs4.OP_EXCHANGE_ID] != 1 || st.Ops[nfs4.OP_CREATE_SESSION] != 1 || st.Ops[nfs4.OP_RECLAIM_COMPLETE] != 1 {
				t.Errorf("setup operations = %v", st.Ops)
			}
			if st.Ops[nfs4.OP_SEQUENCE] < 4 {
				t.Errorf("SEQUENCE ran %d times for the calls above", st.Ops[nfs4.OP_SEQUENCE])
			}
			if err := c.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if err := c.Close(ctx); err != nil {
				t.Errorf("second Close: %v", err)
			}
			if st := srv.Stats(); st.Clients != 0 || st.Sessions != 0 {
				t.Errorf("after Close the server holds %d clients, %d sessions", st.Clients, st.Sessions)
			}
			if _, err := c.GetAttr(ctx, root.Handle); err == nil {
				t.Error("GetAttr after Close succeeded")
			}
		})
	}
}

func TestSessionLimitsFromOptions(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), &nfstest.Options{MaxSlots: 8, MaxRead: 1 << 20})
	c := mustDial(t, srv, "4.1", func(cfg *proto.Config) {
		cfg.MaxInFlight = 3
		cfg.MaxRecordSize = 16 << 10
	})
	// The record limit, not the server's maxread, decides the read size.
	if got, want := c.MaxRead(), uint32(16<<10-4096); got != want {
		t.Errorf("MaxRead = %d, want %d", got, want)
	}
}

func TestConcurrentCallsOverSlots(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), &nfstest.Options{MaxSlots: 4})
	c := mustDial(t, srv, "4.2", func(cfg *proto.Config) { cfg.MaxInFlight = 8 })
	ctx := t.Context()
	root, _ := c.Root(ctx)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 10 {
				ents, err := c.LookupPath(ctx, root.Handle, []string{"hello.txt"})
				if err != nil {
					t.Errorf("LookupPath: %v", err)
					return
				}
				data, _, err := c.Read(ctx, ents[0].Handle, 0, 64)
				if err != nil || string(data) != "hello, world\n" {
					t.Errorf("Read = %q, %v", data, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestReadPlus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		version  string
		wantPlus bool
	}{{"4.1", false}, {"4.2", true}}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), &nfstest.Options{MaxRead: 1 << 20})
			c := mustDial(t, srv, tt.version, nil)
			ctx := t.Context()
			root, _ := c.Root(ctx)
			ents, err := c.LookupPath(ctx, root.Handle, []string{"sparse.bin"})
			if err != nil {
				t.Fatal(err)
			}
			want := sparse()
			got, eof, err := c.Read(ctx, ents[0].Handle, 0, 4096)
			if err != nil || !eof || !bytes.Equal(got, want) {
				t.Fatalf("Read = %d bytes, eof %v, %v; want %d bytes with the hole expanded", len(got), eof, err, len(want))
			}
			// A read starting inside the hole.
			got, _, err = c.Read(ctx, ents[0].Handle, 1000, 2500)
			if err != nil || !bytes.Equal(got, want[1000:]) {
				t.Errorf("Read inside the hole = %d bytes, %v", len(got), err)
			}
			ops := srv.Stats().Ops
			if (ops[nfs4.OP_READ_PLUS] > 0) != tt.wantPlus || (ops[nfs4.OP_READ] > 0) == tt.wantPlus {
				t.Errorf("READ_PLUS x%d, READ x%d, want READ_PLUS only on 4.2", ops[nfs4.OP_READ_PLUS], ops[nfs4.OP_READ])
			}
		})
	}
}

func TestReadPlusEmptyFileKeepsReadPlus(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), nil)
	c := mustDial(t, srv, "4.2", nil)
	ctx := t.Context()
	root, _ := c.Root(ctx)
	ents, err := c.LookupPath(ctx, root.Handle, []string{"empty"})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if data, eof, err := c.Read(ctx, ents[0].Handle, 0, 10); err != nil || len(data) != 0 || !eof {
			t.Fatalf("Read = %q, %v, %v", data, eof, err)
		}
	}
	// A real empty answer is cross-checked with READ each time but never
	// switches READ_PLUS off.
	if got := srv.Stats().Ops[nfs4.OP_READ_PLUS]; got != 3 {
		t.Errorf("READ_PLUS ran %d times for 3 reads, want 3", got)
	}
}

// proxy is an RPC endpoint in front of an nfstest server that can replace
// operations before they reach it and rewrite the reply after.
type proxy struct {
	up  *sunrpc.Client
	srv *fakeserver.Server

	mu sync.Mutex

	// replace may answer an operation itself. The operations before it are
	// still sent upstream, so slot and state stay consistent.
	replace func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool)

	// mutate may change the upstream reply.
	mutate func(res *nfs4.COMPOUND4res)
	seen   map[nfs4.NfsOpnum4]int
}

func newProxy(t *testing.T, up *nfstest.Server) *proxy {
	t.Helper()
	conn, err := up.Dial()
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{up: sunrpc.NewClient(conn, sunrpc.Config{Prog: nfs4.NFS4_PROGRAM, Vers: nfs4.NFS_V4}), seen: map[nfs4.NfsOpnum4]int{}}
	t.Cleanup(func() { _ = p.up.Close() })
	p.srv = &fakeserver.Server{Compound: p.handle}
	return p
}

func (p *proxy) config() proto.Config {
	return cfgFor(func() (net.Conn, error) { return p.srv.Conn(), nil })
}

func (p *proxy) count(op nfs4.NfsOpnum4) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[op]
}

func (p *proxy) handle(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
	p.mu.Lock()
	replace, mutate := p.replace, p.mutate
	for _, op := range args.Argarray {
		p.seen[op.Argop]++
	}
	p.mu.Unlock()
	fwd := *args
	var own *nfs4.NfsResop4
	var ownStatus nfs4.Nfsstat4
	if replace != nil {
		for i, op := range args.Argarray {
			if r, st, ok := replace(op); ok {
				fwd.Argarray = args.Argarray[:i]
				own, ownStatus = &r, st
				break
			}
		}
	}
	var res nfs4.COMPOUND4res
	if len(fwd.Argarray) > 0 {
		if err := p.up.Call(context.Background(), nfs4.NFSPROC4_COMPOUND, &fwd, &res); err != nil {
			return nil
		}
	}
	if mutate != nil {
		mutate(&res)
	}
	if own != nil && (len(fwd.Argarray) == 0 || res.Status == nfs4.NFS4_OK) {
		res.Resarray = append(res.Resarray, *own)
		res.Status = ownStatus
	}
	return &res
}

func TestReadPlusFallbacks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		reply func(nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool)

		// plusAfterTwoReads is how often READ_PLUS is tried over two reads.
		plusAfterTwoReads int
		wantLog           string
	}{
		{
			name: "server says NOTSUPP",
			reply: func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool) {
				if op.Argop != nfs4.OP_READ_PLUS {
					return nfs4.NfsResop4{}, 0, false
				}
				return nfs4.NfsResop4{Resop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4res{Status: nfs4.NFS4ERR_NOTSUPP}}, nfs4.NFS4ERR_NOTSUPP, true
			},
			plusAfterTwoReads: 1,
		},
		{
			name: "server answers with an empty segment",
			reply: func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool) {
				if op.Argop != nfs4.OP_READ_PLUS {
					return nfs4.NfsResop4{}, 0, false
				}
				return nfs4.NfsResop4{Resop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4res{Resok4: &nfs4.ReadPlusRes4{
					Eof: true, Contents: []nfs4.ReadPlusContent{{Content: nfs4.NFS4_CONTENT_DATA, Data: &nfs4.Data4{}}},
				}}}, nfs4.NFS4_OK, true
			},
			plusAfterTwoReads: 1,
			wantLog:           "READ_PLUS without data",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), nil)
			p := newProxy(t, srv)
			p.replace = tt.reply
			var logs bytes.Buffer
			cfg := p.config()
			cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&lockedWriter{w: &logs}, nil)))
			b, err := v4.Dial(t.Context(), cfg, "4.2")
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close(context.Background()) //nolint:errcheck // test
			ctx := t.Context()
			root, _ := b.Root(ctx)
			ents, err := b.LookupPath(ctx, root.Handle, []string{"hello.txt"})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				data, eof, err := b.Read(ctx, ents[0].Handle, 0, 100)
				if err != nil || string(data) != "hello, world\n" || !eof {
					t.Fatalf("Read = %q, %v, %v", data, eof, err)
				}
			}
			if got := p.count(nfs4.OP_READ_PLUS); got != tt.plusAfterTwoReads {
				t.Errorf("READ_PLUS tried %d times, want %d: the answer is remembered", got, tt.plusAfterTwoReads)
			}
			if tt.wantLog != "" && !strings.Contains(logs.String(), tt.wantLog) {
				t.Errorf("log %q lacks %q", logs.String(), tt.wantLog)
			}
		})
	}
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestReadPlusBadReplies(t *testing.T) {
	t.Parallel()
	data := func(off uint64, s string) nfs4.ReadPlusContent {
		return nfs4.ReadPlusContent{Content: nfs4.NFS4_CONTENT_DATA, Data: &nfs4.Data4{Offset: nfs4.Offset4(off), Data: []byte(s)}}
	}
	tests := []struct {
		name     string
		contents []nfs4.ReadPlusContent
		text     string
	}{
		{"offset gap", []nfs4.ReadPlusContent{data(5, "hello")}, "at offset 5, want 0"},
		{"too much data", []nfs4.ReadPlusContent{data(0, strings.Repeat("x", 11))}, "beyond the 10 asked for"},
		{"unknown content", []nfs4.ReadPlusContent{{Content: 7}}, "unknown content type"},
		{"hole at wrong offset", []nfs4.ReadPlusContent{{Content: nfs4.NFS4_CONTENT_HOLE, Hole: &nfs4.DataInfo4{Offset: 3, Length: 4}}}, "at offset 3, want 0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), nil)
			p := newProxy(t, srv)
			p.replace = func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool) {
				if op.Argop != nfs4.OP_READ_PLUS {
					return nfs4.NfsResop4{}, 0, false
				}
				return nfs4.NfsResop4{Resop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4res{
					Resok4: &nfs4.ReadPlusRes4{Contents: tt.contents}}}, nfs4.NFS4_OK, true
			}
			b, err := v4.Dial(t.Context(), p.config(), "4.2")
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close(context.Background()) //nolint:errcheck // test
			root, _ := b.Root(t.Context())
			ents, _ := b.LookupPath(t.Context(), root.Handle, []string{"hello.txt"})
			if _, _, err := b.Read(t.Context(), ents[0].Handle, 0, 10); err == nil || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("Read error = %v, want text %q", err, tt.text)
			}
		})
	}
}

func TestReadPlusHoleLongerThanRequestIsCut(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), nil)
	p := newProxy(t, srv)
	p.replace = func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool) {
		if op.Argop != nfs4.OP_READ_PLUS {
			return nfs4.NfsResop4{}, 0, false
		}
		return nfs4.NfsResop4{Resop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4res{Resok4: &nfs4.ReadPlusRes4{
			Contents: []nfs4.ReadPlusContent{
				{Content: nfs4.NFS4_CONTENT_DATA, Data: &nfs4.Data4{Offset: 4, Data: []byte("ab")}},
				{Content: nfs4.NFS4_CONTENT_HOLE, Hole: &nfs4.DataInfo4{Offset: 6, Length: 1 << 40}},
			}}}}, nfs4.NFS4_OK, true
	}
	b, err := v4.Dial(t.Context(), p.config(), "4.2")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close(context.Background()) //nolint:errcheck // test
	root, _ := b.Root(t.Context())
	ents, _ := b.LookupPath(t.Context(), root.Handle, []string{"hello.txt"})
	got, _, err := b.Read(t.Context(), ents[0].Handle, 4, 10)
	if err != nil || !bytes.Equal(got, append([]byte("ab"), make([]byte, 8)...)) {
		t.Errorf("Read = %q, %v, want ab plus 8 zeros", got, err)
	}
}

func rpcsecGSS() []nfs4.Secinfo4 {
	return []nfs4.Secinfo4{{Flavor: nfs4.RPCSEC_GSS, FlavorInfo: &nfs4.RpcsecGssInfo{Oid: []byte{1, 2, 3}, Qop: 0, Service: nfs4.RPC_GSS_SVC_NONE}}}
}

func TestWrongSec(t *testing.T) {
	t.Parallel()
	sysFlavor := []nfs4.Secinfo4{{Flavor: nfs4.AUTH_SYS}}
	noneFlavor := []nfs4.Secinfo4{{Flavor: nfs4.AUTH_NONE}}
	mixed := append(rpcsecGSS(), nfs4.Secinfo4{Flavor: 99})
	tests := []struct {
		name      string
		version   string
		atRoot    bool // PUTROOTFH fails instead of LOOKUP
		flavors   []nfs4.Secinfo4
		anonymous bool
		text      string
	}{
		{name: "lookup, gss only", version: "4.1", flavors: rpcsecGSS(), text: `"export" requires RPCSEC_GSS`},
		{name: "lookup, gss only 4.0", version: "4.0", flavors: rpcsecGSS(), text: "RPCSEC_GSS, which is not supported"},
		{name: "lookup, anonymous but sys wanted", version: "4.2", flavors: sysFlavor, anonymous: true, text: "disable Anonymous"},
		{name: "lookup, sys but none wanted", version: "4.2", flavors: noneFlavor, text: "set Anonymous"},
		{name: "lookup, odd flavors", version: "4.1", flavors: mixed, text: "flavor 99"},
		{name: "lookup, sys listed and used", version: "4.1", flavors: sysFlavor, text: "refused the client's flavor"},
		{name: "lookup, nothing listed", version: "4.1", text: "did not list"},
		{name: "root, gss only", version: "4.1", atRoot: true, flavors: rpcsecGSS(), text: "the server root requires RPCSEC_GSS"},
		{name: "root on 4.0 cannot ask", version: "4.0", atRoot: true, text: "the server root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, testFS(), nil)
			p := newProxy(t, srv)
			p.replace = func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool) {
				switch {
				case tt.atRoot && op.Argop == nfs4.OP_PUTROOTFH && p.count(nfs4.OP_SECINFO_NO_NAME) == 0:
					return nfs4.NfsResop4{Resop: nfs4.OP_PUTROOTFH, Opputrootfh: &nfs4.PUTROOTFH4res{Status: nfs4.NFS4ERR_WRONGSEC}}, nfs4.NFS4ERR_WRONGSEC, true
				case !tt.atRoot && op.Argop == nfs4.OP_LOOKUP && p.count(nfs4.OP_SECINFO) == 0:
					return nfs4.NfsResop4{Resop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4res{Status: nfs4.NFS4ERR_WRONGSEC}}, nfs4.NFS4ERR_WRONGSEC, true
				case op.Argop == nfs4.OP_SECINFO:
					return nfs4.NfsResop4{Resop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4res{Resok4: tt.flavors}}, nfs4.NFS4_OK, true
				case op.Argop == nfs4.OP_SECINFO_NO_NAME:
					return nfs4.NfsResop4{Resop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: &nfs4.SECINFONONAME4res{Resok4: tt.flavors}}, nfs4.NFS4_OK, true
				}
				return nfs4.NfsResop4{}, 0, false
			}
			cfg := p.config()
			cfg.Anonymous = tt.anonymous
			_, err := v4.Dial(t.Context(), cfg, tt.version)
			if !errors.Is(err, v4.ErrUnsupportedAuth) {
				t.Fatalf("Dial error = %v, want ErrUnsupportedAuth", err)
			}
			if !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error = %q, want text %q", err, tt.text)
			}
			if tt.version != "4.0" {
				if p.count(nfs4.OP_SECINFO)+p.count(nfs4.OP_SECINFO_NO_NAME) == 0 {
					t.Error("the client did not ask the server which flavors it accepts")
				}
				if st := srv.Stats(); st.Sessions != 0 {
					t.Errorf("failed Dial left %d sessions on the server", st.Sessions)
				}
			}
		})
	}
}

func TestWrongSecSecinfoFails(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, testFS(), nil)
	p := newProxy(t, srv)
	p.replace = func(op nfs4.NfsArgop4) (nfs4.NfsResop4, nfs4.Nfsstat4, bool) {
		switch op.Argop {
		case nfs4.OP_LOOKUP:
			return nfs4.NfsResop4{Resop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4res{Status: nfs4.NFS4ERR_WRONGSEC}}, nfs4.NFS4ERR_WRONGSEC, true
		case nfs4.OP_SECINFO:
			return nfs4.NfsResop4{Resop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4res{Status: nfs4.NFS4ERR_ACCESS}}, nfs4.NFS4ERR_ACCESS, true
		}
		return nfs4.NfsResop4{}, 0, false
	}
	_, err := v4.Dial(t.Context(), p.config(), "4.1")
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Status != proto.StatusAccess {
		t.Errorf("Dial error = %v, want a StatusError for ACCESS", err)
	}
}

func TestLookupChunkFollowsMaxOps(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, fstest.MapFS{"a/b/c/d/e": {Data: []byte("x")}}, nil)
	p := newProxy(t, srv)
	p.mutate = func(res *nfs4.COMPOUND4res) {
		for i := range res.Resarray {
			if r := res.Resarray[i].OpcreateSession; r != nil && r.Resok4 != nil {
				r.Resok4.ForeChanAttrs.Maxoperations = 5 // SEQUENCE + PUTFH + one name
			}
		}
	}
	b, err := v4.Dial(t.Context(), p.config(), "4.1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close(context.Background()) //nolint:errcheck // test
	root, _ := b.Root(t.Context())
	before := srv.Stats().Compounds
	ents, err := b.LookupPath(t.Context(), root.Handle, []string{"a", "b", "c", "d", "e"})
	if err != nil || len(ents) != 5 {
		t.Fatalf("LookupPath = %d entries, %v", len(ents), err)
	}
	if got := srv.Stats().Compounds - before; got != 5 {
		t.Errorf("LookupPath used %d compounds for 5 names, want one name per compound under a 5-operation limit", got)
	}
}

func TestSessionRecoversFromBadSession(t *testing.T) {
	t.Parallel()
	faults := new(nfstest.Faults)
	srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
	var logs bytes.Buffer
	c := mustDial(t, srv, "4.1", func(cfg *proto.Config) {
		cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&lockedWriter{w: &logs}, nil)))
	})
	root, _ := c.Root(t.Context())
	faults.BadSessionOnce()
	if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
		t.Errorf("GetAttr after a lost session: %v", err)
	}
	if !strings.Contains(logs.String(), "session replaced") {
		t.Errorf("recovery hook did not log: %q", logs.String())
	}
}

func TestDelayOnSequenceIsRetried(t *testing.T) {
	t.Parallel()
	faults := new(nfstest.Faults)
	srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
	c := mustDial(t, srv, "4.2", nil)
	root, _ := c.Root(t.Context())
	faults.DelayCompounds(2)
	if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
		t.Errorf("GetAttr: %v", err)
	}
}

func TestOperationDelayIsRetried(t *testing.T) {
	t.Parallel()
	faults := new(nfstest.Faults)
	srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Faults: faults})
	c := mustDial(t, srv, "4.1", nil)
	root, _ := c.Root(t.Context())
	faults.DelayOp(nfs4.OP_GETATTR, 2) // SEQUENCE worked, GETATTR asks to wait
	if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
		t.Errorf("GetAttr: %v", err)
	}
}

// TestLeaseRenewalKeepsMountAlive idles for six server leases on the fake
// clock and then uses the mount again.
func TestLeaseRenewalKeepsMountAlive(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.1", "4.2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := nfstest.NewServer(t, testFS(), &nfstest.Options{Memory: true, LeaseTime: 10 * time.Second})
				b, err := v4.Dial(t.Context(), cfgFor(srv.Dial), version)
				if err != nil {
					t.Fatal(err)
				}
				c := b.(*v4.Client)
				if c.Lease() != 10*time.Second {
					t.Fatalf("Lease() = %v", c.Lease())
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				if st := srv.Stats(); st.Clients != 1 {
					t.Errorf("server holds %d clients after a minute idle, want 1", st.Clients)
				}
				root, _ := c.Root(t.Context())
				if _, err := c.GetAttr(t.Context(), root.Handle); err != nil {
					t.Errorf("GetAttr after idling: %v", err)
				}
				if err := c.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				// Close stops the renewal goroutine: the bubble would panic on a leak.
			})
		})
	}
}
