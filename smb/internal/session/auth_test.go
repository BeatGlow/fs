package session

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/internal/spnego"
	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

var testShares = map[string]fs.FS{"share": fstest.MapFS{"a.txt": {Data: []byte("a")}}}

// setFlag returns a Mutate function that ORs bits into the 32-bit (or
// 16-bit, when wide is false) field at body offset off of every
// successful response to cmd.
func setFlag(cmd wire.Command, off int, bits uint32, wide bool) func([]byte) []byte {
	return func(b []byte) []byte {
		for start := 0; start+wire.HeaderSize <= len(b); {
			h, err := wire.DecodeHeader(b[start:])
			if err != nil {
				return b
			}
			p := start + wire.HeaderSize + off
			if h.Command == cmd && h.Status == wire.StatusSuccess && p+4 <= len(b) {
				if wide {
					binary.LittleEndian.PutUint32(b[p:], binary.LittleEndian.Uint32(b[p:])|bits)
				} else {
					binary.LittleEndian.PutUint16(b[p:], binary.LittleEndian.Uint16(b[p:])|uint16(bits)) //nolint:gosec // 16-bit field
				}
			}
			if h.NextCommand == 0 {
				return b
			}
			start += int(h.NextCommand)
		}
		return b
	}
}

func TestSessionAndTree(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		opts      smbtest.Options
		share     string
		wantSetup error
		wantTree  error
		status    wire.Status
	}{
		{name: "anonymous", share: "share"},
		{name: "anonymous on 2.0.2", opts: smbtest.Options{Dialects: []uint16{0x0202}}, share: "SHARE"},
		{name: "denied", opts: smbtest.Options{DenyAnonymous: true}, wantSetup: &StatusError{}, status: wire.StatusAccessDenied},
		{name: "no such share", share: "nope", wantTree: &StatusError{}, status: wire.StatusBadNetworkName},
		{name: "bad share name", share: `a\b`, wantTree: errors.New("")},
		{
			name:      "session encryption",
			opts:      smbtest.Options{Mutate: setFlag(wire.CmdSessionSetup, 2, uint32(wire.SessionFlagEncryptData), false)},
			wantSetup: ErrEncryptionRequired,
		},
		{
			name:     "share encryption",
			opts:     smbtest.Options{Mutate: setFlag(wire.CmdTreeConnect, 4, wire.ShareFlagEncryptData, true)},
			share:    "share",
			wantTree: ErrEncryptionRequired,
		},
		{
			name:  "share encryption ignored on 2.1",
			opts:  smbtest.Options{Dialects: []uint16{0x0210}, Mutate: setFlag(wire.CmdTreeConnect, 4, wire.ShareFlagEncryptData, true)},
			share: "share",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.opts.Shares = testShares
			tt.opts.Credits = 8
			c, _ := dialFake(t, tt.opts, Config{})
			ctx := t.Context()
			if _, err := c.SessionSetup(ctx, ntlm.NewAnonymous("TEST")); err == nil {
				t.Fatal("SessionSetup before NEGOTIATE succeeded")
			}
			if _, err := c.Negotiate(ctx); err != nil {
				t.Fatal(err)
			}
			s, err := c.SessionSetup(ctx, ntlm.NewAnonymous("TEST"))
			if !matches(err, tt.wantSetup, tt.status) {
				t.Fatalf("SessionSetup = %v, want %v", err, tt.wantSetup)
			}
			if err != nil {
				return
			}
			if !s.IsAnonymous() || s.IsGuest() || s.ID == 0 || s.Conn() != c {
				t.Errorf("session %+v", s)
			}
			tr, err := s.TreeConnect(ctx, "server", tt.share)
			if !matches(err, tt.wantTree, tt.status) {
				t.Fatalf("TreeConnect = %v, want %v", err, tt.wantTree)
			}
			if err == nil {
				if tr.ID == 0 || tr.Type != wire.ShareTypeDisk || tr.Session() != s || tr.share != tt.share {
					t.Errorf("tree %+v", tr)
				}
				if err := tr.Disconnect(ctx); err != nil {
					t.Errorf("Disconnect: %v", err)
				}
			}
			if err := s.Logoff(ctx); err != nil {
				t.Errorf("Logoff: %v", err)
			}
		})
	}
}

// matches reports whether err fits want: nil for nil, any error for a
// plain error, a *StatusError with status, or errors.Is otherwise.
func matches(err, want error, status wire.Status) bool {
	var se *StatusError
	switch {
	case want == nil:
		return err == nil
	case errors.As(want, &se):
		return errors.As(err, &se) && se.Status == status
	case errors.Is(want, ErrEncryptionRequired):
		return errors.Is(err, want)
	}
	return err != nil
}

func TestTreeCompound(t *testing.T) {
	t.Parallel()
	c, srv := dialFake(t, smbtest.Options{Shares: testShares, Credits: 8}, Config{})
	ctx := t.Context()
	if _, err := c.Negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := c.SessionSetup(ctx, ntlm.NewAnonymous("TEST"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := s.TreeConnect(ctx, "server", "share")
	if err != nil {
		t.Fatal(err)
	}
	create := &wire.CreateRequest{DesiredAccess: wire.AccessReadData, ShareAccess: 7, CreateDisposition: wire.FileOpen, Name: "a.txt"}
	resps, err := tr.Compound(ctx,
		tr.Request(wire.CmdCreate, func(b []byte, base int) ([]byte, error) { return wire.AppendCreateRequest(b, base, create) }),
		tr.Request(wire.CmdRead, func(b []byte, base int) ([]byte, error) {
			return wire.AppendReadRequest(b, base, &wire.ReadRequest{FileID: wire.RelatedFileID, Length: 10})
		}),
		tr.Request(wire.CmdClose, func(b []byte, base int) ([]byte, error) {
			return wire.AppendCloseRequest(b, base, wire.RelatedFileID, 0)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range resps {
		if r.Header.Status != wire.StatusSuccess {
			t.Errorf("response %d: %v", i, r.Header.Status)
		}
	}
	if data, err := wire.DecodeReadResponse(resps[1].Msg); err != nil || string(data) != "a" {
		t.Errorf("READ = %q, %v", data, err)
	}
	var frames []int
	for _, r := range srv.Requests() {
		if r.Command == smbtest.CommandCreate || r.Command == smbtest.CommandRead || r.Command == smbtest.CommandClose {
			frames = append(frames, r.Frame)
			if r.Related != (r.Command != smbtest.CommandCreate) {
				t.Errorf("command %#x: related %v", r.Command, r.Related)
			}
		}
	}
	if len(frames) != 3 || frames[0] != frames[1] || frames[1] != frames[2] {
		t.Errorf("frames %v, want one frame", frames)
	}
	if _, err := c.Compound(ctx); err == nil {
		t.Error("empty compound accepted")
	}
	if _, err := c.Compound(ctx, &Request{Command: wire.CmdWrite}); !errors.Is(err, errNotAllowed) {
		t.Errorf("WRITE = %v", err)
	}
}

// keyTap passes on the session key of the NTLM client it wraps, once the
// client has one, so that a test server can sign with it.
type keyTap struct {
	*ntlm.Client
	keys chan []byte
}

func (k keyTap) Continue(in []byte) ([]byte, error) {
	out, err := k.Client.Continue(in)
	if key := k.SessionKey(); key != nil {
		k.keys <- key
	}
	return out, err
}

// finalSetup describes how a test rewrites the final SESSION_SETUP
// response: flags ORed into SessionFlags, the security buffer dropped,
// and whether it is sent signed (with the session's real key) or not.
type finalSetup struct {
	flags    uint16
	noToken  bool
	unsigned bool
}

// rewriteSetup returns a Mutate function for a 2.x or 3.0.x connection.
// It turns the server's first negState into request-mic when requestMIC
// is set, and rewrites the final SESSION_SETUP response as f says,
// re-signing it with the key from keys.
func rewriteSetup(t *testing.T, dialect wire.Dialect, keys <-chan []byte, requestMIC bool, f finalSetup) func([]byte) []byte {
	return func(b []byte) []byte {
		h, err := wire.DecodeHeader(b)
		if err != nil || h.Command != wire.CmdSessionSetup || len(b) < wire.HeaderSize+8 {
			return b
		}
		body := b[wire.HeaderSize:]
		switch h.Status {
		case wire.StatusMoreProcessingRequired:
			if requestMIC {
				// negState [0] ENUMERATED accept-incomplete (1) becomes
				// request-mic (3); the response is not signed.
				if i := bytes.Index(b, []byte{0xa0, 0x03, 0x0a, 0x01, 0x01}); i >= 0 {
					b[i+4] = 3
				}
			}
			return b
		case wire.StatusSuccess:
		default:
			return b
		}
		binary.LittleEndian.PutUint16(body[2:], binary.LittleEndian.Uint16(body[2:])|f.flags)
		if f.noToken {
			binary.LittleEndian.PutUint16(body[6:], 0)
			b = b[:wire.HeaderSize+8]
		}
		if f.unsigned {
			binary.LittleEndian.PutUint32(b[16:], binary.LittleEndian.Uint32(b[16:])&^wire.FlagSigned)
			clear(b[48:64])
			return b
		}
		var key [16]byte
		copy(key[:], <-keys)
		alg, signKey := uint16(0), key[:]
		if dialect.Is3() {
			alg, signKey = 1, smbcrypto.KDF(key[:], smbcrypto.LabelSigning30, smbcrypto.ContextSigning30, 128)
		}
		sg, err := smbcrypto.NewSigner(alg, signKey)
		if err != nil {
			t.Error(err)
			return b
		}
		if err := sg.Sign(b, true, false); err != nil {
			t.Error(err)
		}
		return b
	}
}

// TestFinalSessionSetup checks how a user login treats the final
// SESSION_SETUP response: its signature is checked before its flags are
// believed, every dialect needs it signed unless it is a guest or null
// session, and a request-mic is enforced when no final token comes.
func TestFinalSessionSetup(t *testing.T) {
	t.Parallel()
	guest, null := wire.SessionFlagIsGuest, wire.SessionFlagIsNull
	tests := []struct {
		name       string
		dialect    wire.Dialect
		requestMIC bool
		final      finalSetup
		want       error // nil: a session is set up
		wantGuest  bool  // the session is an unsigned guest session
	}{
		{name: "2.1 signed", dialect: wire.Dialect210},
		{name: "3.0.2 signed", dialect: wire.Dialect302},
		{name: "3.0.2 signed without a final token", dialect: wire.Dialect302, final: finalSetup{noToken: true}},
		// MS-SMB2 section 3.3.5.5.3 step 12: the server signs the final
		// response of every session that is neither guest nor null.
		{name: "2.0.2 unsigned", dialect: wire.Dialect202, final: finalSetup{unsigned: true}, want: ErrProtocol},
		{name: "2.1 unsigned", dialect: wire.Dialect210, final: finalSetup{unsigned: true}, want: ErrProtocol},
		{name: "3.0 unsigned", dialect: wire.Dialect300, final: finalSetup{unsigned: true}, want: ErrProtocol},
		{name: "3.0.2 unsigned", dialect: wire.Dialect302, final: finalSetup{unsigned: true}, want: ErrProtocol},
		// A server that knows the password and signs is not mapping to
		// guest, whatever the flags say.
		{name: "2.1 signed guest", dialect: wire.Dialect210, final: finalSetup{flags: guest}, want: ErrProtocol},
		{name: "3.0.2 signed guest", dialect: wire.Dialect302, final: finalSetup{flags: guest}, want: ErrProtocol},
		{name: "3.0.2 signed null", dialect: wire.Dialect302, final: finalSetup{flags: null}, want: ErrProtocol},
		// Map to guest: unsigned and flagged, so an unsigned guest
		// session that smb refuses for a user login.
		{name: "3.0.2 unsigned guest", dialect: wire.Dialect302, final: finalSetup{flags: guest, unsigned: true}, wantGuest: true},
		{name: "unsigned guest after request-mic", dialect: wire.Dialect302, requestMIC: true, final: finalSetup{flags: guest, unsigned: true, noToken: true}, wantGuest: true},
		// RFC 4178 section 5: request-mic makes the server's MIC
		// mandatory, also when the final response has no token.
		{name: "request-mic, no final token", dialect: wire.Dialect302, requestMIC: true, final: finalSetup{noToken: true}, want: spnego.ErrMissingMIC},
		{name: "2.1 request-mic, no final token", dialect: wire.Dialect210, requestMIC: true, final: finalSetup{noToken: true}, want: spnego.ErrMissingMIC},
		{name: "request-mic answered", dialect: wire.Dialect302, requestMIC: true},
		{name: "request-mic, signed guest", dialect: wire.Dialect302, requestMIC: true, final: finalSetup{flags: guest, noToken: true}, want: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			keys := make(chan []byte, 1)
			opts := smbtest.Options{
				Shares:   testShares,
				Credits:  8,
				Users:    map[string]string{"alice": alice.Password},
				Dialects: []uint16{uint16(tt.dialect)},
				Mutate:   rewriteSetup(t, tt.dialect, keys, tt.requestMIC, tt.final),
			}
			c, _ := dialFake(t, opts, Config{Encryption: EncryptOff})
			ctx := t.Context()
			if _, err := c.Negotiate(ctx); err != nil {
				t.Fatal(err)
			}
			mech := keyTap{Client: ntlm.NewClient(alice, "TEST", "cifs/test"), keys: keys}
			s, err := c.SessionSetup(ctx, mech)
			switch {
			case tt.want == nil && err != nil:
				t.Fatalf("SessionSetup = %v, want a session", err)
			case tt.want != nil:
				if !errors.Is(err, tt.want) {
					t.Fatalf("SessionSetup = %v, want %v", err, tt.want)
				}
				if errors.Is(err, ErrSigningUnavailable) {
					t.Errorf("SessionSetup = %v, which smb would retry", err)
				}
				return
			}
			if s.IsGuest() != tt.wantGuest || s.Signed() == tt.wantGuest {
				t.Errorf("guest %v, signed %v; want guest %v", s.IsGuest(), s.Signed(), tt.wantGuest)
			}
			if _, err := s.TreeConnect(ctx, "server", "share"); err != nil {
				t.Errorf("TreeConnect: %v", err)
			}
		})
	}
}

// TestUnsignedGuestWithEncryption checks that a user login answered with an
// unsigned guest session that also asks for encryption fails with
// ErrUnsignedGuest, next to the encryption error: the answer can be forged,
// and the encryption error would hide that.
func TestUnsignedGuestWithEncryption(t *testing.T) {
	t.Parallel()
	opts := smbtest.Options{
		Shares:     testShares,
		Credits:    8,
		MapToGuest: true,
		Mutate:     setFlag(wire.CmdSessionSetup, 2, uint32(wire.SessionFlagEncryptData), false),
	}
	c, _ := dialFake(t, opts, Config{})
	ctx := t.Context()
	if _, err := c.Negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := c.SessionSetup(ctx, ntlm.NewClient(ntlm.Credentials{User: "carol", Password: "pw"}, "TEST", "cifs/test"))
	if !errors.Is(err, ErrUnsignedGuest) || !errors.Is(err, ErrEncryptionRequired) {
		t.Fatalf("SessionSetup = %v, want ErrUnsignedGuest and ErrEncryptionRequired", err)
	}
}
