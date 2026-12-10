package session

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/internal/ntlm"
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
				if tr.ID == 0 || tr.Type != wire.ShareTypeDisk || tr.Session() != s || tr.Share != tt.share {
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
	if _, err := c.Compound(ctx, &Request{Command: wire.CmdWrite}); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("WRITE = %v", err)
	}
}
