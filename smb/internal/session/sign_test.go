package session

import (
	"errors"
	"testing"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// The test account. The password is a test value only.
var alice = ntlm.Credentials{User: "alice", Password: "alice-secret-1"}

// clearSigned returns a Mutate function that clears the signed flag of
// every successful response to cmd.
func clearSigned(cmd wire.Command) func([]byte) []byte {
	return func(b []byte) []byte {
		if h, err := wire.DecodeHeader(b); err == nil && h.Command == cmd && h.Status == wire.StatusSuccess {
			b[16] &^= byte(wire.FlagSigned)
		}
		return b
	}
}

// flipSignature returns a Mutate function that flips a signature bit of
// every signed response to cmd.
func flipSignature(cmd wire.Command) func([]byte) []byte {
	return func(b []byte) []byte {
		if h, err := wire.DecodeHeader(b); err == nil && h.Command == cmd && h.Flags&wire.FlagSigned != 0 {
			b[48] ^= 0x10
		}
		return b
	}
}

func TestSigning(t *testing.T) {
	t.Parallel()
	const (
		hmac = 0
		cmac = 1
		gmac = 2
	)
	tests := []struct {
		name      string
		opts      smbtest.Options
		cfg       Config
		guest     bool
		wantAlg   int
		wantSetup error
		wantTree  error
	}{
		{name: "2.0.2", opts: smbtest.Options{Dialects: []uint16{0x0202}}, wantAlg: hmac},
		{name: "2.1", opts: smbtest.Options{Dialects: []uint16{0x0210}}, wantAlg: hmac},
		{name: "3.0", opts: smbtest.Options{Dialects: []uint16{0x0300}}, wantAlg: cmac},
		{name: "3.0.2", opts: smbtest.Options{Dialects: []uint16{0x0302}}, wantAlg: cmac},
		{name: "3.1.1 gmac", wantAlg: gmac},
		{name: "3.1.1 cmac", opts: smbtest.Options{SigningAlgorithms: []uint16{1}}, wantAlg: cmac},
		{name: "3.1.1 hmac", opts: smbtest.Options{SigningAlgorithms: []uint16{0}}, wantAlg: hmac},
		{name: "server requires signing", opts: smbtest.Options{SigningRequired: true}, wantAlg: gmac},
		{name: "client requires signing", cfg: Config{RequireSigning: true}, wantAlg: gmac},
		{name: "guest is unsigned", opts: smbtest.Options{MapToGuest: true}, guest: true, wantAlg: -1},
		{name: "guest with RequireSigning", opts: smbtest.Options{MapToGuest: true}, cfg: Config{RequireSigning: true}, guest: true, wantSetup: ErrSigningUnavailable},
		{name: "3.1.1 final response unsigned", opts: smbtest.Options{Mutate: clearSigned(wire.CmdSessionSetup)}, wantSetup: ErrProtocol},
		{name: "final response forged", opts: smbtest.Options{Mutate: flipSignature(wire.CmdSessionSetup)}, wantSetup: ErrProtocol},
		{name: "2.1 final response forged", opts: smbtest.Options{Dialects: []uint16{0x0210}, Mutate: flipSignature(wire.CmdSessionSetup)}, wantSetup: ErrProtocol},
		{name: "tree connect forged", opts: smbtest.Options{Mutate: flipSignature(wire.CmdTreeConnect)}, wantAlg: gmac, wantTree: ErrProtocol},
		{name: "tree connect unsigned", opts: smbtest.Options{Mutate: clearSigned(wire.CmdTreeConnect)}, wantAlg: gmac, wantTree: ErrProtocol},
		{name: "3.0 validate negotiate", opts: smbtest.Options{Dialects: []uint16{0x0202, 0x0300}}, cfg: Config{Dialects: []wire.Dialect{wire.Dialect202, wire.Dialect300}}, wantAlg: cmac},
		{name: "3.0 downgrade", opts: smbtest.Options{Dialects: []uint16{0x0300}, BadValidateNegotiate: true}, wantAlg: cmac, wantTree: ErrDowngrade},
		{name: "3.0.2 downgrade", opts: smbtest.Options{Dialects: []uint16{0x0302}, BadValidateNegotiate: true}, wantAlg: cmac, wantTree: ErrDowngrade},
		{name: "validate denied", opts: smbtest.Options{Dialects: []uint16{0x0300}, Fail: failValidate(uint32(wire.StatusAccessDenied))}, wantAlg: cmac, wantTree: ErrDowngrade},
		{name: "validate not supported", opts: smbtest.Options{Dialects: []uint16{0x0300}, Fail: failValidate(uint32(wire.StatusNotSupported))}, wantAlg: cmac},
		{name: "no validate when only 2.x offered", opts: smbtest.Options{BadValidateNegotiate: true}, cfg: Config{Dialects: []wire.Dialect{wire.Dialect202, wire.Dialect210}}, wantAlg: hmac},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.opts.Shares = testShares
			tt.opts.Credits = 8
			tt.opts.Users = map[string]string{"alice": alice.Password}
			// Encrypted requests are not signed; these cases test signing.
			tt.cfg.Encryption = EncryptOff
			c, srv := dialFake(t, tt.opts, tt.cfg)
			ctx := t.Context()
			if _, err := c.Negotiate(ctx); err != nil {
				t.Fatal(err)
			}
			creds := alice
			if tt.guest {
				creds = ntlm.Credentials{User: "nobody", Password: "x"}
			}
			s, err := c.SessionSetup(ctx, ntlm.NewClient(creds, "TEST", "cifs/test"))
			if !errors.Is(err, tt.wantSetup) {
				t.Fatalf("SessionSetup = %v, want %v", err, tt.wantSetup)
			}
			if err != nil {
				return
			}
			if s.SigningAlgorithm != tt.wantAlg || s.Signed() != (tt.wantAlg >= 0) || s.IsGuest() != tt.guest {
				t.Errorf("algorithm %d, signed %v, guest %v; want algorithm %d", s.SigningAlgorithm, s.Signed(), s.IsGuest(), tt.wantAlg)
			}
			tr, err := s.TreeConnect(ctx, "server", "share")
			if !errors.Is(err, tt.wantTree) {
				t.Fatalf("TreeConnect = %v, want %v", err, tt.wantTree)
			}
			if err != nil {
				// A bad signature or a downgrade ends the connection.
				if _, err := s.TreeConnect(ctx, "server", "share"); err == nil {
					t.Error("connection still usable")
				}
				return
			}
			if err := tr.Disconnect(ctx); err != nil {
				t.Errorf("Disconnect: %v", err)
			}
			if err := s.Logoff(ctx); err != nil {
				t.Errorf("Logoff: %v", err)
			}
			for _, r := range srv.Requests() {
				if s.Signed() && r.SessionID == s.ID && r.Command != uint16(wire.CmdSessionSetup) && (!r.Signed || !r.SignatureOK) {
					t.Errorf("command %d: signed %v, ok %v", r.Command, r.Signed, r.SignatureOK)
				}
			}
		})
	}
}

// failValidate answers FSCTL_VALIDATE_NEGOTIATE_INFO with status.
func failValidate(status uint32) func(smbtest.Request) uint32 {
	return func(r smbtest.Request) uint32 {
		if r.Command == uint16(wire.CmdIoctl) && r.CtlCode == wire.FsctlValidateNegotiateInfo {
			return status
		}
		return 0
	}
}
