package client

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/beatglow/fs/sftp/internal/sftptest"
	"github.com/beatglow/fs/sftp/internal/wire"
)

func TestInit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		so           *sftptest.Options
		cfg          Config
		wantMaxRead  int
		wantLimits   bool
		wantMaxItems int
	}{
		{"no limits extension", &sftptest.Options{NoLimits: true}, Config{}, 32768, false, 0},
		{"default limits", nil, Config{}, wire.DefaultMaxRead, true, 0},
		{
			"server read cap", &sftptest.Options{Limits: &wire.ServerLimits{MaxPacket: 34000, MaxRead: 4096, MaxWrite: 4096, MaxOpenHandles: 7}},
			Config{}, 4096, true, 7,
		},
		{
			"server packet cap", &sftptest.Options{Limits: &wire.ServerLimits{MaxPacket: 1000, MaxRead: 0}},
			Config{}, 1000 - dataOverhead, true, 0,
		},
		{
			"config cap", nil, Config{MaxReadSize: 1000}, 1000, true, 0,
		},
		{
			"config cap without extension", &sftptest.Options{NoLimits: true}, Config{MaxReadSize: 1000}, 1000, false, 0,
		},
		{
			"small packet cap", &sftptest.Options{NoLimits: true}, Config{MaxPacket: 100}, 100 - dataOverhead, false, 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, info := startInit(t, testFS(), tc.so, tc.cfg)
			if info.Version != 3 || info.MaxRead != tc.wantMaxRead || (info.Limits != nil) != tc.wantLimits || info.MaxOpenHandles != tc.wantMaxItems {
				t.Fatalf("info = %+v (limits %+v), want max read %d", info, info.Limits, tc.wantMaxRead)
			}
			if p.c.MaxRead() != tc.wantMaxRead {
				t.Fatalf("MaxRead() = %d", p.c.MaxRead())
			}
			if _, has := info.Extensions[wire.ExtLimits]; has != (tc.so == nil || !tc.so.NoLimits) {
				t.Fatalf("extensions %v", info.Extensions)
			}
		})
	}
}

func TestInitExtensionsMap(t *testing.T) {
	t.Parallel()
	_, info := startInit(t, testFS(), &sftptest.Options{Extensions: []wire.Extension{{Name: "x@y", Data: "7"}}}, Config{})
	if info.Extensions["x@y"] != "7" || info.Extensions[wire.ExtLimits] != "1" {
		t.Fatalf("extensions %v", info.Extensions)
	}
}

func TestInitWrongVersion(t *testing.T) {
	t.Parallel()
	for _, v := range []uint32{2, 4, 6} {
		p := start(t, testFS(), &sftptest.Options{Version: v}, Config{})
		_, err := p.c.Init(context.Background())
		if !errors.Is(err, ErrVersion) {
			t.Fatalf("version %d: err = %v", v, err)
		}
	}
}

func TestInitLimitsRefused(t *testing.T) {
	t.Parallel()
	rec, lg := newRecorder()
	p := start(t, testFS(), nil, Config{Logger: lg})
	p.b.Faults().Add(sftptest.Fault{Op: wire.TypeExtended, HasStatus: true, Status: wire.StatusOpUnsupported})
	info, err := p.c.Init(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Limits != nil || info.MaxRead != wire.DefaultMaxRead {
		t.Fatalf("info %+v", info)
	}
	if !rec.has("sftp limits query refused") || !rec.has("sftp session ready") {
		t.Fatalf("log %v", rec.msgs)
	}
}

func TestInitBadLimitsReply(t *testing.T) {
	t.Parallel()
	conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
		if e, ok := req.(*wire.Extended); ok {
			send(&wire.ExtendedReply{Header: wire.Header{ID: e.ID}, Data: []byte{1, 2, 3}})
		}
	})
	// rawServer announces no extensions; announce by wrapping: use a second server.
	_ = conn
	conn2 := rawServerExt(t, func(req wire.Message, send func(wire.Message)) {
		if e, ok := req.(*wire.Extended); ok {
			send(&wire.ExtendedReply{Header: wire.Header{ID: e.ID}, Data: []byte{1, 2, 3}})
		}
	})
	c := New(conn2, Config{})
	defer func() { _ = c.Close() }()
	info, err := c.Init(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Limits != nil {
		t.Fatal("bad limits reply must be ignored")
	}
}

func TestInitUnexpectedReply(t *testing.T) {
	t.Parallel()
	cc, sc := pipePair()
	go func() {
		_, _, _ = wire.ReadFrame(sc, 0)
		b, _ := wire.Marshal(nil, &wire.StatusReply{Header: wire.Header{ID: 0}, Code: wire.StatusOK}, 0)
		_, _ = sc.Write(b)
	}()
	c := New(cc, Config{})
	defer func() { _ = c.Close() }()
	if _, err := c.Init(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v", err)
	}
}

func TestStatAndFriends(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{})
	ctx, cancel := ctx5()
	defer cancel()
	c := p.c

	a, err := c.Stat(ctx, "/hello.txt")
	if err != nil || !a.HasSize() || a.Size != 13 || a.IsDir() || a.MTime != 1_700_000_000 {
		t.Fatalf("Stat = %+v, %v", a, err)
	}
	a, err = c.Stat(ctx, "/music")
	if err != nil || !a.IsDir() {
		t.Fatalf("Stat dir = %+v, %v", a, err)
	}
	// Stat follows links, LStat does not.
	a, err = c.Stat(ctx, "/link")
	if err != nil || a.IsSymlink() || a.Size != 13 {
		t.Fatalf("Stat link = %+v, %v", a, err)
	}
	a, err = c.LStat(ctx, "/link")
	if err != nil || !a.IsSymlink() {
		t.Fatalf("LStat link = %+v, %v", a, err)
	}
	target, err := c.ReadLink(ctx, "/link")
	if err != nil || target != "hello.txt" {
		t.Fatalf("ReadLink = %q, %v", target, err)
	}
	rp, err := c.RealPath(ctx, "/dirlink/../music/./sub")
	if err != nil || rp != "/music/sub" {
		t.Fatalf("RealPath = %q, %v", rp, err)
	}
	rp, err = c.RealPath(ctx, ".")
	if err != nil || rp != "/" {
		t.Fatalf("RealPath . = %q, %v", rp, err)
	}
	rp, err = c.RealPath(ctx, "/dirlink/a.flac")
	if err != nil || rp != "/music/a.flac" {
		t.Fatalf("RealPath through link = %q, %v", rp, err)
	}

	h, err := c.Open(ctx, "/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	a, err = c.FStat(ctx, h)
	if err != nil || a.Size != 13 {
		t.Fatalf("FStat = %+v, %v", a, err)
	}
	if err := c.CloseHandle(ctx, h); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FStat(ctx, h); err == nil {
		t.Fatal("FStat after close must fail")
	}
}

func TestStatusErrors(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{})
	ctx, cancel := ctx5()
	defer cancel()
	c := p.c

	_, err := c.Stat(ctx, "/nope")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != wire.StatusNoSuchFile || !errors.Is(err, fs.ErrNotExist) || se.Retryable() {
		t.Fatalf("Stat missing: %v", err)
	}
	if !strings.Contains(err.Error(), "stat") || !strings.Contains(err.Error(), "NO_SUCH_FILE") {
		t.Fatalf("message %q", err)
	}
	if _, err := c.Open(ctx, "/music"); err == nil {
		t.Fatal("opening a directory must fail")
	}

	for _, tc := range []struct {
		code  wire.Status
		is    error
		retry bool
	}{
		{wire.StatusPermissionDenied, fs.ErrPermission, false},
		{wire.StatusOpUnsupported, fs.ErrInvalid, false},
		{wire.StatusConnectionLost, nil, true},
		{wire.StatusNoConnection, nil, true},
		{wire.StatusFailure, nil, false},
		{wire.StatusBadMessage, nil, false},
	} {
		p.b.Faults().Reset()
		p.b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, HasStatus: true, Status: tc.code})
		_, err := c.Stat(ctx, "/hello.txt")
		if !errors.As(err, &se) || se.Code != tc.code || se.Retryable() != tc.retry {
			t.Fatalf("code %v: %v", tc.code, err)
		}
		if tc.is != nil && !errors.Is(err, tc.is) {
			t.Fatalf("code %v: errors.Is(%v) false", tc.code, tc.is)
		}
		if errors.Is(err, io.EOF) {
			t.Fatal("only EOF is io.EOF")
		}
	}
	// The connection survives every status.
	select {
	case <-c.Done():
		t.Fatal("client died on a status error")
	default:
	}
	if err := (&StatusError{Op: "read", Code: wire.StatusEOF}); !errors.Is(err, io.EOF) || err.Error() != "sftp read: EOF" {
		t.Fatalf("EOF status: %v", err)
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{})
	ctx, cancel := ctx5()
	defer cancel()
	c := p.c
	h, err := c.Open(ctx, "/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Read(ctx, h, 7, 100)
	if err != nil || string(got) != "world\n" {
		t.Fatalf("Read = %q, %v", got, err)
	}
	if _, err := c.Read(ctx, h, 13, 10); !errors.Is(err, io.EOF) {
		t.Fatalf("at EOF: %v", err)
	}
	if _, err := c.Read(ctx, h, 1<<40, 10); !errors.Is(err, io.EOF) {
		t.Fatalf("far past EOF: %v", err)
	}
	if got, err := c.Read(ctx, h, 0, 0); got != nil || err != nil {
		t.Fatalf("zero length: %q, %v", got, err)
	}
	if _, err := c.Read(ctx, Handle("bogus"), 0, 1); err == nil {
		t.Fatal("bad handle must fail")
	}
	e, err := c.Open(ctx, "/empty")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(ctx, e, 0, 10); !errors.Is(err, io.EOF) {
		t.Fatalf("empty file: %v", err)
	}
}

func TestOpenSendsOnlyRead(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{})
	ctx, cancel := ctx5()
	defer cancel()
	// The fake server answers any other flag with PERMISSION_DENIED, so a
	// successful Open proves FlagRead alone was sent.
	if _, err := p.c.Open(ctx, "/hello.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestReadDir(t *testing.T) {
	t.Parallel()
	big := testFS()
	for i := range 20 {
		big["many/"+strings.Repeat("f", i+1)] = big["music/b.flac"]
	}
	tests := []struct {
		name string
		so   *sftptest.Options
		cfg  Config
		dir  string
		want []string
	}{
		{"music", nil, Config{}, "/music", []string{"a.flac", "b.flac", "sub"}},
		{"through link", nil, Config{}, "/dirlink", []string{"a.flac", "b.flac", "sub"}},
		{"no dots from server", &sftptest.Options{NoDots: true}, Config{}, "/music", []string{"a.flac", "b.flac", "sub"}},
		{"no attrs", &sftptest.Options{NoAttrs: true}, Config{}, "/music", []string{"a.flac", "b.flac", "sub"}},
		{"serial", &sftptest.Options{Serial: true}, Config{}, "/music", []string{"a.flac", "b.flac", "sub"}},
		{"root", nil, Config{}, "/", []string{"big.bin", "dirlink", "empty", "hello.txt", "link", "many", "music"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, _ := startInit(t, big, tc.so, tc.cfg)
			ctx, cancel := ctx5()
			defer cancel()
			ents, err := p.c.ReadDir(ctx, tc.dir)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range ents {
				names = append(names, e.Name)
				noAttrs := tc.so != nil && tc.so.NoAttrs
				if noAttrs != (e.Attrs.Flags == 0) {
					t.Fatalf("%s: attrs %+v", e.Name, e.Attrs)
				}
				if e.Longname == "" {
					t.Fatalf("%s: no longname", e.Name)
				}
			}
			slices.Sort(names)
			if !slices.Equal(names, tc.want) {
				t.Fatalf("names %v, want %v", names, tc.want)
			}
			// Handle closed again.
			if st := p.b.Stats(); st.OpenHandles != 0 {
				t.Fatalf("open handles %d after ReadDir", st.OpenHandles)
			}
		})
	}
}

func TestReadDirPaging(t *testing.T) {
	t.Parallel()
	root := testFS()
	for i := range 25 {
		root["many/"+strings.Repeat("f", i+1)] = root["music/b.flac"]
	}
	p, _ := startInit(t, root, &sftptest.Options{DirPage: 4}, Config{})
	ctx, cancel := ctx5()
	defer cancel()
	ents, err := p.c.ReadDir(ctx, "/many")
	if err != nil || len(ents) != 25 {
		t.Fatalf("got %d entries, %v", len(ents), err)
	}
	// 27 entries with dots, 4 per page: 7 pages plus the EOF reply.
	if n := p.b.Stats().Requests[wire.TypeReadDir]; n != 8 {
		t.Fatalf("%d READDIR requests, want 8", n)
	}
}

func TestReadDirErrors(t *testing.T) {
	t.Parallel()
	root := testFS()
	for i := range 10 {
		root["many/"+strings.Repeat("f", i+1)] = root["music/b.flac"]
	}
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		p, _ := startInit(t, root, nil, Config{})
		if _, err := p.c.ReadDir(context.Background(), "/nope"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	})
	t.Run("file not dir", func(t *testing.T) {
		t.Parallel()
		p, _ := startInit(t, root, nil, Config{})
		if _, err := p.c.ReadDir(context.Background(), "/hello.txt"); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("entry cap", func(t *testing.T) {
		t.Parallel()
		p, _ := startInit(t, root, nil, Config{MaxDirEntries: 9})
		if _, err := p.c.ReadDir(context.Background(), "/many"); !errors.Is(err, ErrTooManyEntries) {
			t.Fatal(err)
		}
		if st := p.b.Stats(); st.OpenHandles != 0 {
			t.Fatalf("handle leaked: %d", st.OpenHandles)
		}
	})
	t.Run("entry cap exact", func(t *testing.T) {
		t.Parallel()
		p, _ := startInit(t, root, nil, Config{MaxDirEntries: 10})
		if ents, err := p.c.ReadDir(context.Background(), "/many"); err != nil || len(ents) != 10 {
			t.Fatalf("%d, %v", len(ents), err)
		}
	})
	for _, name := range []string{"a/b", "x\x00y", "", "../etc"} {
		t.Run("hostile "+strings.ReplaceAll(name, "\x00", "NUL"), func(t *testing.T) {
			t.Parallel()
			p, _ := startInit(t, root, nil, Config{})
			p.b.Faults().Add(sftptest.Fault{Op: wire.TypeName, Names: []string{"ok", name}})
			_, err := p.c.ReadDir(context.Background(), "/music")
			if !errors.Is(err, ErrBadName) {
				t.Fatalf("err = %v", err)
			}
			select {
			case <-p.c.Done():
				t.Fatal("a bad name must not kill the connection")
			default:
			}
		})
	}
	t.Run("status error mid-listing", func(t *testing.T) {
		t.Parallel()
		p, _ := startInit(t, root, nil, Config{})
		p.b.Faults().Add(sftptest.Fault{Op: wire.TypeReadDir, HasStatus: true, Status: wire.StatusFailure})
		if _, err := p.c.ReadDir(context.Background(), "/music"); err == nil {
			t.Fatal("want error")
		}
		if st := p.b.Stats(); st.OpenHandles != 0 {
			t.Fatalf("handle leaked: %d", st.OpenHandles)
		}
	})
}

func TestReadDirNoProgress(t *testing.T) {
	t.Parallel()
	calls := 0
	conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
		switch m := req.(type) {
		case *wire.PathRequest:
			send(&wire.HandleReply{Header: wire.Header{ID: m.ID}, Handle: "d"})
		case *wire.HandleRequest:
			calls++
			send(&wire.NameReply{Header: wire.Header{ID: m.ID}})
		case *wire.Close:
			send(&wire.StatusReply{Header: wire.Header{ID: m.ID}})
		}
	})
	c := New(conn, Config{})
	defer func() { _ = c.Close() }()
	if _, err := c.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadDir(context.Background(), "/"); !errors.Is(err, ErrNoProgress) {
		t.Fatalf("err = %v", err)
	}
	if calls != maxEmpty {
		t.Fatalf("%d READDIRs, want %d", calls, maxEmpty)
	}
}

func TestNoWriteOperations(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{MaxReadSize: 512})
	ctx, cancel := ctx5()
	defer cancel()
	c := p.c
	_, _ = c.Stat(ctx, "/hello.txt")
	_, _ = c.LStat(ctx, "/link")
	_, _ = c.ReadLink(ctx, "/link")
	_, _ = c.RealPath(ctx, ".")
	_, _ = c.ReadDir(ctx, "/music")
	h, _ := c.Open(ctx, "/big.bin")
	_, _ = c.FStat(ctx, h)
	buf := make([]byte, 5000)
	_, _ = c.ReadAt(ctx, h, buf, 0)
	_ = c.CloseHandle(ctx, h)
	allowed := []wire.Type{
		wire.TypeInit, wire.TypeOpen, wire.TypeClose, wire.TypeRead, wire.TypeLStat, wire.TypeFStat,
		wire.TypeOpenDir, wire.TypeReadDir, wire.TypeRealPath, wire.TypeStat, wire.TypeReadLink, wire.TypeExtended,
	}
	for typ, n := range p.b.Stats().Requests {
		if !slices.Contains(allowed, typ) {
			t.Errorf("client sent %d %v requests", n, typ)
		}
	}
}

func TestReadDataTooLong(t *testing.T) {
	t.Parallel()
	conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
		if r, ok := req.(*wire.Read); ok {
			send(&wire.Data{Header: wire.Header{ID: r.ID}, Data: make([]byte, r.Len+1)})
		}
	})
	c := New(conn, Config{})
	defer func() { _ = c.Close() }()
	if _, err := c.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(context.Background(), "h", 0, 10); !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v", err)
	}
}

func TestUnexpectedReplyType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		call func(c *Client) error
		resp func(id uint32) wire.Message
	}{
		{"stat gets name", func(c *Client) error { _, err := c.Stat(context.Background(), "x"); return err },
			func(id uint32) wire.Message { return &wire.NameReply{Header: wire.Header{ID: id}} }},
		{"stat gets OK", func(c *Client) error { _, err := c.Stat(context.Background(), "x"); return err },
			func(id uint32) wire.Message { return &wire.StatusReply{Header: wire.Header{ID: id}} }},
		{"realpath two names", func(c *Client) error { _, err := c.RealPath(context.Background(), "x"); return err },
			func(id uint32) wire.Message {
				return &wire.NameReply{Header: wire.Header{ID: id}, Entries: make([]wire.NameEntry, 2)}
			}},
		{"open gets attrs", func(c *Client) error { _, err := c.Open(context.Background(), "x"); return err },
			func(id uint32) wire.Message { return &wire.AttrsReply{Header: wire.Header{ID: id}} }},
		{"close gets handle", func(c *Client) error { return c.CloseHandle(context.Background(), "h") },
			func(id uint32) wire.Message { return &wire.HandleReply{Header: wire.Header{ID: id}, Handle: "h"} }},
		{"read gets attrs", func(c *Client) error { _, err := c.Read(context.Background(), "h", 0, 1); return err },
			func(id uint32) wire.Message { return &wire.AttrsReply{Header: wire.Header{ID: id}} }},
		{"read gets OK", func(c *Client) error { _, err := c.Read(context.Background(), "h", 0, 1); return err },
			func(id uint32) wire.Message { return &wire.StatusReply{Header: wire.Header{ID: id}} }},
		{"read gets failure", func(c *Client) error { _, err := c.Read(context.Background(), "h", 0, 1); return err },
			func(id uint32) wire.Message {
				return &wire.StatusReply{Header: wire.Header{ID: id}, Code: wire.StatusFailure}
			}},
		{"opendir gets data", func(c *Client) error { _, err := c.ReadDir(context.Background(), "x"); return err },
			func(id uint32) wire.Message { return &wire.Data{Header: wire.Header{ID: id}} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
				send(tc.resp(req.(wire.IDer).RequestID()))
			})
			c := New(conn, Config{})
			defer func() { _ = c.Close() }()
			if _, err := c.Init(context.Background()); err != nil {
				t.Fatal(err)
			}
			err := tc.call(c)
			if err == nil {
				t.Fatal("want error")
			}
			if tc.name != "read gets failure" && !errors.Is(err, ErrProtocol) {
				t.Fatalf("err = %v", err)
			}
			select {
			case <-c.Done():
				t.Fatal("a wrong reply type must not kill the client")
			default:
			}
		})
	}
}

func TestReadDirUnexpectedReplies(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]func(id uint32) wire.Message{
		"data":      func(id uint32) wire.Message { return &wire.Data{Header: wire.Header{ID: id}} },
		"OK status": func(id uint32) wire.Message { return &wire.StatusReply{Header: wire.Header{ID: id}} },
		"failure": func(id uint32) wire.Message {
			return &wire.StatusReply{Header: wire.Header{ID: id}, Code: wire.StatusPermissionDenied}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
				switch m := req.(type) {
				case *wire.PathRequest:
					send(&wire.HandleReply{Header: wire.Header{ID: m.ID}, Handle: "d"})
				case *wire.HandleRequest:
					send(second(m.ID))
				case *wire.Close:
					send(&wire.StatusReply{Header: wire.Header{ID: m.ID}})
				}
			})
			c := New(conn, Config{})
			defer func() { _ = c.Close() }()
			if _, err := c.Init(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := c.ReadDir(context.Background(), "/"); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestConcurrentRequests(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{MaxInFlight: 8})
	ctx, cancel := ctx5()
	defer cancel()
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := []string{"/hello.txt", "/big.bin", "/music", "/link", "/nope"}[i%5]
			_, err := p.c.Stat(ctx, path)
			if (i%5 == 4) != (err != nil) {
				t.Errorf("Stat(%s): %v", path, err)
			}
		}()
	}
	wg.Wait()
	if st := p.b.Stats(); st.MaxInFlight > 8 {
		t.Fatalf("server saw %d in flight, cap is 8", st.MaxInFlight)
	}
}
