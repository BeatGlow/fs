package client

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

func newClient(t *testing.T, opts smbtest.Options, tree fs.FS, cfg ...Config) (*Client, *smbtest.Server) {
	t.Helper()
	cfg = append(cfg, Config{})
	opts.Shares = map[string]fs.FS{"share": tree}
	if opts.Credits == 0 {
		opts.Credits = 16
	}
	srv, err := smbtest.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	nc, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	conn := session.NewConn(nc, session.Config{})
	t.Cleanup(func() { _ = conn.Close() })
	ctx := t.Context()
	if _, err := conn.Negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := conn.SessionSetup(ctx, ntlm.NewAnonymous("TEST"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := s.TreeConnect(ctx, "server", "share")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(ctx, tr, cfg[0])
	if err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func TestCleanInShare(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in, want string
		err      error
	}{
		{"a/b", "a/b", nil},
		{"/a//b/", "a/b", nil},
		{"a/./b/../c", "a/c", nil},
		{"a/..", ".", nil},
		{"", ".", nil},
		{"..", "", ErrSymlinkEscapes},
		{"a/../../b", "", ErrSymlinkEscapes},
	}
	for _, tt := range tests {
		got, err := cleanInShare(tt.in)
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("cleanInShare(%q) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.err)
		}
	}
}

func TestWireName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{".": "", "a": "a", "a/b/c": `a\b\c`} {
		if got := wireName(in); got != want {
			t.Errorf("WireName(%q) = %q, want %q", in, got, want)
		}
	}
}

// symlinkResponse builds a STOPPED_ON_SYMLINK error response for an open
// of a path whose last unparsed bytes number unparsed.
func symlinkResponse(sub string, relative bool, unparsed int) *session.Response {
	name := wire.AppendUTF16(nil, sub)
	var flags uint32
	if relative {
		flags = wire.SymlinkFlagRelative
	}
	d := make([]byte, 28, 28+len(name))
	le := binary.LittleEndian.PutUint32
	le16 := func(b []byte, v int) { binary.LittleEndian.PutUint16(b, uint16(v)) } //nolint:gosec // small test data
	le(d[0:], uint32(24+len(name)))                                               //nolint:gosec // small
	le(d[4:], 0x4C4D5953)
	le(d[8:], wire.ReparseTagSymlink)
	le16(d[12:], 12+len(name))
	le16(d[14:], unparsed)
	le16(d[16:], 0)
	le16(d[18:], len(name))
	le16(d[20:], 0)
	le16(d[22:], 0)
	le(d[24:], flags)
	d = append(d, name...)
	msg := make([]byte, wire.HeaderSize, wire.HeaderSize+8+len(d))
	msg = append(msg, 9, 0, 0, 0, 0, 0, 0, 0)
	le(msg[wire.HeaderSize+4:], uint32(len(d))) //nolint:gosec // small
	msg = append(msg, d...)
	return &session.Response{Header: wire.Header{Status: wire.StatusStoppedOnSymlink}, Msg: msg}
}

func TestFollowLink(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		open     string
		sub      string
		relative bool
		unparsed int
		want     string
		err      error
	}{
		{"file", `links\rel`, `..\hello.txt`, true, 0, "hello.txt", nil},
		{"middle", `links\dir\a.txt`, `..\dir`, true, 12, "dir/a.txt", nil},
		{"root link", `top`, `dir`, true, 0, "dir", nil},
		{"absolute", `links\abs`, `\??\C:\x`, false, 0, "", ErrSymlinkEscapes},
		{"escape", `links\esc`, `..\..\x`, true, 0, "", ErrSymlinkEscapes},
		{"odd unparsed", `a\b`, `c`, true, 1, "", session.ErrProtocol},
		{"unparsed too long", `a\b`, `c`, true, 100, "", session.ErrProtocol},
		{"unparsed tail", `ab\c`, `x`, true, 4, "x/c", nil},
		{"unparsed mid-name", `ab\c`, `x`, true, 2, "", session.ErrProtocol},
		{"nothing parsed", `ab`, `x`, true, 4, "", session.ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := followLink(tt.open, symlinkResponse(tt.sub, tt.relative, tt.unparsed))
			if got.next != tt.want || !errors.Is(err, tt.err) {
				t.Errorf("followLink = %q, %v; want %q, %v", got.next, err, tt.want, tt.err)
			}
		})
	}
	if _, err := followLink("a", &session.Response{Msg: make([]byte, wire.HeaderSize)}); !errors.Is(err, session.ErrProtocol) {
		t.Errorf("short error response: %v", err)
	}
}

func TestOps(t *testing.T) {
	t.Parallel()
	big := make([]byte, 150000)
	for i := range big {
		big[i] = byte(i * 7)
	}
	tree := fstest.MapFS{
		"f.txt":     {Data: []byte("0123456789")},
		"big":       {Data: big},
		"d/x":       {Data: []byte("x")},
		"d/y":       {Data: []byte("y")},
		"d/z":       {Data: []byte("z")},
		"d/link":    {Data: []byte("x"), Mode: fs.ModeSymlink},
		"emptydir":  {Mode: fs.ModeDir | 0o755},
		"dlink":     {Data: []byte("d"), Mode: fs.ModeSymlink},
		"bad/\\x":   {Data: []byte("bad")},
		"bad/ok":    {Data: []byte("ok")},
		"bad/a\x00": {Data: []byte("nul")},
	}
	c, _ := newClient(t, smbtest.Options{DirBatch: 2}, tree)
	ctx := t.Context()
	wantChunk := 64 << 10
	if c.tree.Session().Conn().MultiCredit() {
		wantChunk = 1 << 20
	}
	if c.ReadChunk() != wantChunk || c.VolumeSerial() != smbtest.DefaultVolumeSerial {
		t.Errorf("chunk %d serial %#x", c.ReadChunk(), c.VolumeSerial())
	}

	info, err := c.Stat(ctx, ".", "f.txt")
	if err != nil || info.EndOfFile != 10 || info.IsDir() || info.FileID == 0 {
		t.Fatalf("Stat = %+v, %v", info, err)
	}
	if info, err := c.Stat(ctx, ".", "dlink"); err != nil || !info.IsDir() {
		t.Errorf("Stat(dlink) = %+v, %v", info, err)
	}
	var se *session.StatusError
	if _, err := c.Stat(ctx, ".", "nope"); !errors.As(err, &se) || se.Status != wire.StatusObjectNameNotFound {
		t.Errorf("Stat(nope) = %v", err)
	}

	for _, dir := range []string{"d", "dlink"} {
		ents, err := c.List(ctx, ".", dir)
		if err != nil || len(ents) != 4 {
			t.Errorf("List(%s) = %d entries, %v", dir, len(ents), err)
		}
	}
	if ents, err := c.List(ctx, ".", "emptydir"); err != nil || len(ents) != 0 {
		t.Errorf("List(emptydir) = %v, %v", ents, err)
	}
	if ents, err := c.List(ctx, ".", "bad"); err != nil || len(ents) != 1 || ents[0].Name != "ok" {
		t.Errorf("List(bad) = %v, %v", ents, err)
	}
	if _, err := c.List(ctx, ".", "f.txt"); err == nil {
		t.Error("List(file) succeeded")
	}

	h, err := c.Open(ctx, ".", "f.txt")
	if err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 7)
	if n, err := c.ReadAt(ctx, h, p, 2); n != 7 || err != nil || string(p) != "2345678" {
		t.Errorf("ReadAt = %d %q %v", n, p, err)
	}
	if n, err := c.ReadAt(ctx, h, p, 6); n != 4 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt at end = %d %v", n, err)
	}
	if _, err := c.ReadAt(ctx, h, p, -1); err == nil {
		t.Error("negative offset accepted")
	}
	if err := c.Close(ctx, h); err != nil {
		t.Error(err)
	}
	if err := c.Close(ctx, h); !errors.As(err, &se) {
		t.Errorf("second Close = %v", err)
	}

	h, err = c.Open(ctx, ".", "big")
	if err != nil {
		t.Fatal(err)
	}
	q := make([]byte, len(big))
	if n, err := c.ReadAt(ctx, h, q, 0); n != len(big) || err != nil || string(q) != string(big) {
		t.Errorf("ReadAt(big) = %d, %v", n, err)
	}
	c.closeDetached(h.ID)

	h, err = c.Open(ctx, ".", "dlink")
	if err != nil || h.Path != "d" {
		t.Fatalf("Open(dlink) = %+v, %v", h, err)
	}
	var names []string
	for restart := true; ; restart = false {
		batch, err := c.ReadDir(ctx, h, restart)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range batch {
			names = append(names, e.Name)
		}
	}
	if len(names) != 4 {
		t.Errorf("ReadDir = %v", names)
	}
	if _, err := c.ReadAt(ctx, h, p, 0); err == nil {
		t.Error("ReadAt on a directory succeeded")
	}
	c.closeDetached(h.ID)
}
