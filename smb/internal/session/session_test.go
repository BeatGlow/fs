package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// dialFake starts a fake server with opts and returns a connection to it.
func dialFake(t *testing.T, opts smbtest.Options, cfg Config) (*Conn, *smbtest.Server) {
	t.Helper()
	srv, dial, err := smbtest.NewPipeServer(opts)
	if err != nil {
		t.Fatalf("NewPipeServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	nc, err := dial(t.Context(), "tcp", srv.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c := NewConn(nc, cfg)
	t.Cleanup(func() { _ = c.Close() })
	return c, srv
}

func TestNegotiateDialects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		server      []uint16
		client      []wire.Dialect
		want        wire.Dialect
		wantCipher  uint16
		wantSigning uint16
		multiCredit bool
	}{
		{"2.0.2", []uint16{0x0202}, nil, wire.Dialect202, 0, wire.SigningHMACSHA256, false},
		{"2.1", []uint16{0x0202, 0x0210}, nil, wire.Dialect210, 0, wire.SigningHMACSHA256, true},
		{"3.0", []uint16{0x0300}, nil, wire.Dialect300, wire.CipherAES128CCM, wire.SigningAESCMAC, true},
		{"3.0.2", []uint16{0x0210, 0x0302}, nil, wire.Dialect302, wire.CipherAES128CCM, wire.SigningAESCMAC, true},
		{"3.1.1", nil, nil, wire.Dialect311, wire.CipherAES128GCM, wire.SigningAESGMAC, true},
		{"client limits to 2.1", nil, []wire.Dialect{wire.Dialect210, wire.Dialect202}, wire.Dialect210, 0, wire.SigningHMACSHA256, true},
		{"client limits to 3.0.2", nil, []wire.Dialect{wire.Dialect302}, wire.Dialect302, wire.CipherAES128CCM, wire.SigningAESCMAC, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, srv := dialFake(t, smbtest.Options{Dialects: tt.server, MaxReadSize: 4 << 20}, Config{Dialects: tt.client, ServerName: "nas"})
			n, err := c.Negotiate(t.Context())
			if err != nil {
				t.Fatalf("Negotiate: %v", err)
			}
			if n.Dialect != tt.want || n.Cipher != tt.wantCipher || n.SigningAlgorithm != tt.wantSigning {
				t.Errorf("got dialect %v cipher %d signing %d, want %v %d %d",
					n.Dialect, n.Cipher, n.SigningAlgorithm, tt.want, tt.wantCipher, tt.wantSigning)
			}
			if n.MaxReadSize != 4<<20 || n.ServerGUID != smbtest.DefaultServerGUID {
				t.Errorf("MaxReadSize %d, ServerGUID % x", n.MaxReadSize, n.ServerGUID)
			}
			if got := c.multiCredit.Load(); got != tt.multiCredit {
				t.Errorf("multiCredit = %v, want %v", got, tt.multiCredit)
			}
			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].Command != 0 || reqs[0].MessageID != 0 {
				t.Fatalf("server saw %+v, want one NEGOTIATE with MessageId 0", reqs)
			}
			// MS-SMB2 3.2.4.2.2.2: ClientGuid is zero when only 2.0.2 is
			// implemented; Capabilities are zero without 3.x.
			body := reqs[0].Raw[wire.HeaderSize:]
			maxOffered := c.cfg.Dialects[len(c.cfg.Dialects)-1]
			if caps := binary.LittleEndian.Uint32(body[8:]); maxOffered.Is3() != (caps != 0) {
				t.Errorf("request Capabilities %#x with highest dialect %v", caps, maxOffered)
			}
			if c.Negotiated() != n {
				t.Error("Negotiated() does not return the result")
			}
		})
	}
}

// TestNegotiatePreauth recomputes the 3.1.1 pre-authentication hash from
// the bytes the server saw and sent.
func TestNegotiatePreauth(t *testing.T) {
	t.Parallel()
	var sentResp []byte
	c, srv := dialFake(t, smbtest.Options{Mutate: func(b []byte) []byte {
		sentResp = bytes.Clone(b)
		return b
	}}, Config{})
	n, err := c.Negotiate(t.Context())
	if err != nil {
		t.Fatalf("Negotiate: %v", err)
	}
	var want smbcrypto.PreauthHash
	want.Add(srv.Requests()[0].Raw)
	want.Add(sentResp)
	if n.Preauth != want {
		t.Errorf("Preauth = %x, want %x", n.Preauth[:8], want[:8])
	}
}

// Offsets into the NEGOTIATE response body (MS-SMB2 section 2.2.4).
const (
	offDialect  = wire.HeaderSize + 4
	offCtxCount = wire.HeaderSize + 6
)

func put16(off int, v uint16) func([]byte) []byte {
	return func(b []byte) []byte { binary.LittleEndian.PutUint16(b[off:], v); return b }
}

// findContext returns the offset of the first context of typ in a 3.1.1
// response.
func findContext(b []byte, typ uint16) int {
	off := int(binary.LittleEndian.Uint32(b[wire.HeaderSize+60:]))
	for range int(binary.LittleEndian.Uint16(b[offCtxCount:])) {
		if binary.LittleEndian.Uint16(b[off:]) == typ {
			return off
		}
		off = (off + 8 + int(binary.LittleEndian.Uint16(b[off+2:])) + 7) &^ 7
	}
	return -1
}

func TestNegotiateRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		opts   smbtest.Options
		cfg    Config
		want   error
		status wire.Status
	}{
		{"unoffered dialect", smbtest.Options{Dialects: []uint16{0x0302}, Mutate: put16(offDialect, 0x0311)},
			Config{Dialects: []wire.Dialect{wire.Dialect302}}, ErrProtocol, 0},
		{"downgrade to unoffered 2.0.2", smbtest.Options{Mutate: put16(offDialect, 0x0202)},
			Config{Dialects: []wire.Dialect{wire.Dialect300, wire.Dialect311}}, ErrProtocol, 0},
		{"wildcard dialect", smbtest.Options{Mutate: put16(offDialect, 0x02FF)}, Config{}, ErrProtocol, 0},
		{"contexts stripped", smbtest.Options{Mutate: put16(offCtxCount, 0)}, Config{}, ErrProtocol, 0},
		{"small MaxReadSize", smbtest.Options{MaxReadSize: 4096}, Config{}, ErrProtocol, 0},
		{"unoffered cipher", smbtest.Options{Mutate: func(b []byte) []byte {
			binary.LittleEndian.PutUint16(b[findContext(b, wire.CtxEncryption)+10:], wire.CipherAES256GCM)
			return b
		}}, Config{Ciphers: []uint16{wire.CipherAES128GCM}}, ErrProtocol, 0},
		{"unoffered signing", smbtest.Options{Mutate: func(b []byte) []byte {
			binary.LittleEndian.PutUint16(b[findContext(b, wire.CtxSigning)+10:], 7)
			return b
		}}, Config{}, ErrProtocol, 0},
		{"preauth not SHA-512", smbtest.Options{Mutate: func(b []byte) []byte {
			binary.LittleEndian.PutUint16(b[findContext(b, wire.CtxPreauthIntegrity)+12:], 2)
			return b
		}}, Config{}, ErrProtocol, 0},
		{"duplicate preauth", smbtest.Options{Mutate: func(b []byte) []byte {
			binary.LittleEndian.PutUint16(b[findContext(b, wire.CtxSigning):], wire.CtxPreauthIntegrity)
			return b
		}}, Config{}, ErrProtocol, 0},
		{"malformed StructureSize", smbtest.Options{Mutate: put16(wire.HeaderSize, 64)}, Config{}, wire.ErrMalformed, 0},
		{"wrong command", smbtest.Options{Mutate: put16(12, uint16(wire.CmdEcho))}, Config{}, ErrProtocol, 0},
		{"error status", smbtest.Options{Status: uint32(wire.StatusNotSupported)}, Config{}, nil, wire.StatusNotSupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// In a bubble the wait for the connection to close below has
			// a fake deadline, so a busy machine can't run it out.
			synctest.Test(t, func(t *testing.T) {
				c, _ := dialFake(t, tt.opts, tt.cfg)
				_, err := c.Negotiate(t.Context())
				if tt.status != 0 {
					var se *StatusError
					if !errors.As(err, &se) || se.Status != tt.status {
						t.Fatalf("error = %v, want status %v", err, tt.status)
					}
				} else if !errors.Is(err, tt.want) {
					t.Fatalf("error = %v, want %v", err, tt.want)
				}
				select {
				case <-c.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("connection still up after a failed negotiate")
				}
			})
		})
	}
}

func TestNegotiateSecurityMode(t *testing.T) {
	t.Parallel()
	c, srv := dialFake(t, smbtest.Options{SigningRequired: true}, Config{RequireSigning: true})
	n, err := c.Negotiate(t.Context())
	if err != nil {
		t.Fatalf("Negotiate: %v", err)
	}
	if !n.SigningRequired() {
		t.Error("SigningRequired() = false with a server that requires signing")
	}
	raw := srv.Requests()[0].Raw
	if mode := binary.LittleEndian.Uint16(raw[wire.HeaderSize+4:]); mode != wire.SigningRequired {
		t.Errorf("request SecurityMode = %#x, want SIGNING_REQUIRED", mode)
	}
}

func TestBadFrames(t *testing.T) {
	t.Parallel()
	frame := func(first byte, n int) []byte {
		b := []byte{first, byte(n >> 16), byte(n >> 8), byte(n)} //nolint:gosec // 24-bit length by design
		return append(b, make([]byte, min(n, 128))...)
	}
	tests := []struct {
		name string
		raw  []byte
	}{
		{"non-zero type byte", frame(0x85, 64)},
		{"zero length", frame(0, 0)},
		{"oversized", frame(0, 1<<20)},
		{"truncated", frame(0, 100)},
		{"SMB1 reply", append([]byte{0, 0, 0, 64, 0xFF, 'S', 'M', 'B'}, make([]byte, 60)...)},
		{"transform header", append([]byte{0, 0, 0, 64, 0xFD, 'S', 'M', 'B'}, make([]byte, 60)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _ := dialFake(t, smbtest.Options{RawResponse: tt.raw}, Config{maxFrame: 1 << 16})
			if _, err := c.Negotiate(t.Context()); err == nil {
				t.Fatal("Negotiate succeeded on a bad frame")
			}
		})
	}
}

func TestAllowList(t *testing.T) {
	t.Parallel()
	for cmd := range wire.Command(0x14) {
		err := checkCommand(cmd)
		denied := cmd == wire.CmdWrite || cmd == wire.CmdFlush || cmd == wire.CmdLock ||
			cmd == wire.CmdSetInfo || cmd == wire.CmdChangeNotify || cmd == wire.CmdOplockBreak ||
			cmd == wire.CmdServerToClient
		if denied != errors.Is(err, errNotAllowed) {
			t.Errorf("checkCommand(%v) = %v", cmd, err)
		}
	}
	create := func(name string, access, disposition, options uint32) []byte {
		msg, err := wire.AppendCreateRequest(make([]byte, wire.HeaderSize), 0, &wire.CreateRequest{
			DesiredAccess: access, CreateDisposition: disposition, CreateOptions: options, Name: name,
		})
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	ioctl := func(code uint32) []byte {
		msg, err := wire.AppendIoctlRequest(make([]byte, wire.HeaderSize), 0, &wire.IoctlRequest{CtlCode: code})
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	const read = wire.AccessReadData | wire.AccessReadAttributes | wire.AccessSynchronize
	const pipeAccess = read | wire.AccessWriteData
	tests := []struct {
		name string
		cmd  wire.Command
		pipe bool
		msg  []byte
		ok   bool
	}{
		{"read a file", wire.CmdCreate, false, create(`dir\a.flac`, read, wire.FileOpen, 0), true},
		{"srvsvc on IPC$", wire.CmdCreate, true, create("srvsvc", pipeAccess, wire.FileOpen, wire.OptNonDirectoryFile), true},
		{"SRVSVC on IPC$", wire.CmdCreate, true, create("SRVSVC", pipeAccess, wire.FileOpen, 0), true},
		{"read another pipe", wire.CmdCreate, true, create("lsarpc", read, wire.FileOpen, 0), true},
		{"write another pipe", wire.CmdCreate, true, create("lsarpc", pipeAccess, wire.FileOpen, 0), false},
		{"srvsvc file on a disk share", wire.CmdCreate, false, create("srvsvc", pipeAccess, wire.FileOpen, 0), false},
		{"write data", wire.CmdCreate, false, create("a", wire.AccessWriteData, wire.FileOpen, 0), false},
		{"append data", wire.CmdCreate, false, create("a", 0x4, wire.FileOpen, 0), false},
		{"write attributes", wire.CmdCreate, false, create("a", 0x100, wire.FileOpen, 0), false},
		{"delete", wire.CmdCreate, false, create("a", 0x10000, wire.FileOpen, 0), false},
		{"write DAC", wire.CmdCreate, false, create("a", 0x40000, wire.FileOpen, 0), false},
		{"maximum allowed", wire.CmdCreate, false, create("a", 0x02000000, wire.FileOpen, 0), false},
		{"generic write", wire.CmdCreate, false, create("a", 0x40000000, wire.FileOpen, 0), false},
		{"generic all", wire.CmdCreate, false, create("a", 0x10000000, wire.FileOpen, 0), false},
		{"create a file", wire.CmdCreate, false, create("a", read, 2, 0), false},
		{"overwrite", wire.CmdCreate, false, create("a", read, 4, 0), false},
		{"delete on close", wire.CmdCreate, false, create("a", read, wire.FileOpen, 0x1000), false},
		{"srvsvc delete on close", wire.CmdCreate, true, create("srvsvc", pipeAccess, wire.FileOpen, 0x1000), false},
		{"short CREATE", wire.CmdCreate, false, make([]byte, wire.HeaderSize+10), false},
		{"short message", wire.CmdCreate, false, make([]byte, 10), false},
		{"transceive on IPC$", wire.CmdIoctl, true, ioctl(wire.FsctlPipeTransceive), true},
		{"transceive on a disk share", wire.CmdIoctl, false, ioctl(wire.FsctlPipeTransceive), false},
		{"reparse point", wire.CmdIoctl, false, ioctl(wire.FsctlGetReparsePoint), true},
		{"reparse point on IPC$", wire.CmdIoctl, true, ioctl(wire.FsctlGetReparsePoint), false},
		{"validate negotiate", wire.CmdIoctl, false, ioctl(wire.FsctlValidateNegotiateInfo), true},
		{"validate negotiate on IPC$", wire.CmdIoctl, true, ioctl(wire.FsctlValidateNegotiateInfo), true},
		{"set reparse point", wire.CmdIoctl, false, ioctl(0x000900A4), false},
		{"copy chunk", wire.CmdIoctl, false, ioctl(0x001440F2), false},
		{"short IOCTL", wire.CmdIoctl, false, make([]byte, wire.HeaderSize+4), false},
		{"read", wire.CmdRead, false, make([]byte, wire.HeaderSize), true},
	}
	for _, tt := range tests {
		err := checkMessage(&Request{Command: tt.cmd, pipe: tt.pipe}, tt.msg)
		if (err == nil) != tt.ok || (err != nil && !errors.Is(err, errNotAllowed)) {
			t.Errorf("%s: checkMessage = %v", tt.name, err)
		}
	}
	if createName(create("x", 0, 1, 0), make([]byte, 56)) != "" {
		t.Error("createName read a name from a body with no name offset")
	}
	bad := create("ab", 0, 1, 0)
	bad[len(bad)-1] = 0xD8 // unpaired surrogate
	if n := createName(bad, bad[wire.HeaderSize:]); n != "" {
		t.Errorf("createName(bad UTF-16) = %q", n)
	}

	// A denied command never reaches the transport.
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := NewConn(a, Config{})
	defer func() { _ = c.Close() }()
	_, _, err := c.roundTrip(t.Context(), &Request{Command: wire.CmdWrite, Body: func(b []byte, _ int) ([]byte, error) { return b, nil }})
	if !errors.Is(err, errNotAllowed) {
		t.Errorf("roundTrip(WRITE) = %v, want ErrNotAllowed", err)
	}
}

// pipeServer answers requests on a net.Pipe by hand, for tests that need
// responses the fake server will not produce.
type pipeServer struct {
	t  *testing.T
	nc net.Conn
}

func (p pipeServer) readRequest() wire.Header {
	p.t.Helper()
	msg, err := readFrame(p.nc, 1<<20)
	if err != nil {
		p.t.Errorf("server read: %v", err)
		return wire.Header{}
	}
	h, err := wire.DecodeHeader(msg)
	if err != nil {
		p.t.Errorf("server decode: %v", err)
	}
	return h
}

// reply sends one frame holding the given messages, compounded.
func (p pipeServer) reply(msgs ...[]byte) {
	p.t.Helper()
	b := startFrame(nil)
	for i, m := range msgs {
		if i < len(msgs)-1 {
			for len(m)%8 != 0 {
				m = append(m, 0)
			}
			binary.LittleEndian.PutUint32(m[20:], uint32(len(m))) //nolint:gosec // test messages are small
		}
		b = append(b, m...)
	}
	_ = finishFrame(b)
	if _, err := p.nc.Write(b); err != nil {
		p.t.Errorf("server write: %v", err)
	}
}

func respMsg(h wire.Header, body ...byte) []byte {
	h.Flags |= wire.FlagServerToRedir
	return append(wire.AppendHeader(nil, &h), body...)
}

func echoReq() *Request {
	return &Request{Command: wire.CmdEcho, Body: func(b []byte, _ int) ([]byte, error) {
		return append(b, 4, 0, 0, 0), nil
	}}
}

func TestReaderCompoundPendingAndCredits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		srv := pipeServer{t, b}
		c := NewConn(a, Config{})
		defer func() { _ = c.Close() }()

		type res struct {
			r   *Response
			err error
		}
		done := make(chan res, 2)
		go func() {
			r, _, err := c.roundTrip(context.Background(), echoReq())
			done <- res{r, err}
		}()
		h0 := srv.readRequest()
		if h0.MessageID != 0 {
			t.Fatalf("first MessageId = %d", h0.MessageID)
		}
		// An unsolicited message and an unknown id are dropped; an interim
		// response grants 2 credits, and the answer 1 (the compound case
		// is in TestCompoundUnknownMessage).
		srv.reply(respMsg(wire.Header{Command: wire.CmdOplockBreak, MessageID: wire.UnsolicitedMessageID}))
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, Status: wire.StatusPending, Flags: wire.FlagAsyncCommand, AsyncID: 1, Credits: 2}))
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: 99}, 4, 0, 0, 0))
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: 0, Credits: 1}, 4, 0, 0, 0))
		r := <-done
		if r.err != nil || r.r.Header.MessageID != 0 {
			t.Fatalf("roundTrip = %+v, %v", r.r, r.err)
		}
		if got := c.win.available(); got != 3 {
			t.Errorf("available credits = %d, want 3", got)
		}

		// A response with the wrong command fails that request only.
		go func() {
			_, _, err := c.roundTrip(context.Background(), echoReq())
			done <- res{err: err}
		}()
		h1 := srv.readRequest()
		srv.reply(respMsg(wire.Header{Command: wire.CmdRead, MessageID: h1.MessageID, Credits: 1}))
		if r := <-done; !errors.Is(r.err, ErrProtocol) {
			t.Errorf("mismatched command: %v, want ErrProtocol", r.err)
		}
		select {
		case <-c.Done():
			t.Error("connection closed after a mismatched command")
		default:
		}

		// A bad compound offset closes the connection.
		go func() {
			_, _, err := c.roundTrip(context.Background(), echoReq())
			done <- res{err: err}
		}()
		h2 := srv.readRequest()
		m := respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h2.MessageID, NextCommand: 12}, make([]byte, 16)...)
		srv.reply(m)
		if r := <-done; !errors.Is(r.err, ErrProtocol) {
			t.Errorf("bad NextCommand: %v, want ErrProtocol", r.err)
		}
		<-c.Done()
		_ = b.Close()
	})
}

func TestCancelAndClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		srv := pipeServer{t, b}
		c := NewConn(a, Config{})

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		errc := make(chan error, 1)
		go func() {
			_, _, err := c.roundTrip(ctx, echoReq())
			errc <- err
		}()
		srv.readRequest()
		if err := <-errc; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("roundTrip = %v, want DeadlineExceeded", err)
		}
		if h := srv.readRequest(); h.Command != wire.CmdCancel || h.MessageID != 0 {
			t.Errorf("after the deadline the client sent %v id %d, want CANCEL id 0", h.Command, h.MessageID)
		}
		// No credit left, and the only request in flight was given up
		// on: the server may never answer it, so the next call fails at
		// once instead of waiting.
		if _, _, err := c.roundTrip(context.Background(), echoReq()); !errors.Is(err, ErrNoCredits) {
			t.Errorf("call with only an abandoned request in flight = %v, want ErrNoCredits", err)
		}
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
		if _, _, err := c.roundTrip(context.Background(), echoReq()); !errors.Is(err, ErrClosed) {
			t.Errorf("roundTrip after Close = %v", err)
		}
		_ = b.Close()
		// synctest.Test fails if the reader goroutine is still running.
	})
}

func TestServerHangup(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		srv := pipeServer{t, b}
		c := NewConn(a, Config{})
		defer func() { _ = c.Close() }()
		errc := make(chan error, 1)
		go func() {
			_, _, err := c.roundTrip(context.Background(), echoReq())
			errc <- err
		}()
		srv.readRequest()
		_ = b.Close()
		if err := <-errc; !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			t.Errorf("roundTrip after hangup = %v", err)
		}
	})
}

func FuzzFrameReader(f *testing.F) {
	f.Add([]byte{0, 0, 0, 4, 1, 2, 3, 4})
	f.Add([]byte{0, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{0x85, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for {
			msg, err := readFrame(r, 1<<16)
			if err != nil {
				return
			}
			if len(msg) == 0 || len(msg) > 1<<16 {
				t.Fatalf("frame of %d bytes accepted", len(msg))
			}
		}
	})
}
