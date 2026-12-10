package session

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// flipWire flips one bit at off of every encrypted response.
func flipWire(off int) func([]byte) []byte {
	return func(b []byte) []byte {
		b[off] ^= 1
		return b
	}
}

// mutateTreeConnect applies f to the TREE_CONNECT response before the
// server encrypts it.
func mutateTreeConnect(f func([]byte)) func([]byte) []byte {
	return func(b []byte) []byte {
		if binary.LittleEndian.Uint16(b[12:]) == uint16(wire.CmdTreeConnect) {
			f(b)
		}
		return b
	}
}

// plaintextAnswers makes the server answer in the clear where it would
// encrypt: Mutate keeps each response's plaintext, and MutateWire sends
// that instead of the transform.
func plaintextAnswers(o *smbtest.Options) {
	var mu sync.Mutex
	var last []byte
	o.Mutate = func(b []byte) []byte {
		mu.Lock()
		last = append(last[:0], b...)
		mu.Unlock()
		return b
	}
	o.MutateWire = func([]byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), last...)
	}
}

func TestEncryption(t *testing.T) {
	t.Parallel()
	var (
		v30  = []uint16{0x0300}
		v302 = []uint16{0x0302}
		v21  = []uint16{0x0210}
		off  = Config{Encryption: EncryptOff}
	)
	tests := []struct {
		name       string
		opts       smbtest.Options
		plainResp  bool
		cfg        Config
		guest      bool
		wantSetup  error
		wantTree   error
		wantCipher uint16
		sessEnc    bool
		treeEnc    bool
	}{
		{name: "3.0 session", opts: smbtest.Options{Dialects: v30, EncryptData: true}, wantCipher: wire.CipherAES128CCM, sessEnc: true},
		{name: "3.0.2 session", opts: smbtest.Options{Dialects: v302, EncryptData: true}, wantCipher: wire.CipherAES128CCM, sessEnc: true},
		{name: "3.1.1 AES-128-GCM", opts: smbtest.Options{EncryptData: true, Ciphers: []uint16{wire.CipherAES128GCM}}, wantCipher: wire.CipherAES128GCM, sessEnc: true},
		{name: "3.1.1 AES-128-CCM", opts: smbtest.Options{EncryptData: true, Ciphers: []uint16{wire.CipherAES128CCM}}, wantCipher: wire.CipherAES128CCM, sessEnc: true},
		{name: "3.1.1 AES-256-GCM", opts: smbtest.Options{EncryptData: true, Ciphers: []uint16{wire.CipherAES256GCM}}, wantCipher: wire.CipherAES256GCM, sessEnc: true},
		{name: "3.1.1 AES-256-CCM", opts: smbtest.Options{EncryptData: true, Ciphers: []uint16{wire.CipherAES256CCM}}, wantCipher: wire.CipherAES256CCM, sessEnc: true},
		{name: "3.1.1 AES-256-GCM HMAC signing", opts: smbtest.Options{EncryptData: true, Ciphers: []uint16{wire.CipherAES256GCM}, SigningAlgorithms: []uint16{0}}, wantCipher: wire.CipherAES256GCM, sessEnc: true},
		{name: "3.1.1 AES-128-CCM CMAC signing", opts: smbtest.Options{EncryptData: true, Ciphers: []uint16{wire.CipherAES128CCM}, SigningAlgorithms: []uint16{1}}, wantCipher: wire.CipherAES128CCM, sessEnc: true},
		{name: "server prefers GCM", opts: smbtest.Options{EncryptData: true}, wantCipher: wire.CipherAES128GCM, sessEnc: true},
		{name: "share only", opts: smbtest.Options{EncryptShares: []string{"SHARE"}}, cfg: off, wantCipher: wire.CipherAES128GCM, treeEnc: true},
		{name: "3.0 share only", opts: smbtest.Options{Dialects: v30, EncryptShares: []string{"share"}}, cfg: off, wantCipher: wire.CipherAES128CCM, treeEnc: true},
		{name: "encrypts by default", wantCipher: wire.CipherAES128GCM, sessEnc: true},
		{name: "3.0 encrypts by default", opts: smbtest.Options{Dialects: v30}, wantCipher: wire.CipherAES128CCM, sessEnc: true},
		{name: "2.1 stays in the clear by default", opts: smbtest.Options{Dialects: v21}},
		{name: "guest stays in the clear by default", opts: smbtest.Options{MapToGuest: true}, guest: true},
		{name: "off: keys but no encryption", cfg: off, wantCipher: wire.CipherAES128GCM},
		{name: "off still obeys the server", opts: smbtest.Options{EncryptData: true}, cfg: off, wantCipher: wire.CipherAES128GCM, sessEnc: true},
		{name: "client requires encryption", cfg: Config{Encryption: EncryptOn}, wantCipher: wire.CipherAES128GCM, sessEnc: true},
		{name: "3.0 client requires encryption", opts: smbtest.Options{Dialects: v30}, cfg: Config{Encryption: EncryptOn}, wantCipher: wire.CipherAES128CCM, sessEnc: true},
		{name: "2.1 cannot encrypt", opts: smbtest.Options{Dialects: v21}, cfg: Config{Encryption: EncryptOn}, wantSetup: ErrEncryptionUnavailable},
		{name: "2.1 encrypted share ignored", opts: smbtest.Options{Dialects: v21, EncryptShares: []string{"share"}, AllowUnencrypted: true}},
		{name: "no shared cipher", opts: smbtest.Options{Ciphers: []uint16{}}, cfg: Config{Encryption: EncryptOn}, wantSetup: ErrEncryptionUnavailable},
		{name: "guest with RequireEncryption", opts: smbtest.Options{MapToGuest: true}, cfg: Config{Encryption: EncryptOn}, guest: true, wantSetup: ErrEncryptionUnavailable},
		{name: "guest on encrypted share", opts: smbtest.Options{MapToGuest: true, EncryptShares: []string{"share"}}, guest: true, wantTree: ErrEncryptionRequired},
		{name: "tag tampered", opts: smbtest.Options{EncryptData: true, MutateWire: flipWire(4)}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "nonce tampered", opts: smbtest.Options{EncryptData: true, MutateWire: flipWire(20)}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "size tampered", opts: smbtest.Options{EncryptData: true, MutateWire: flipWire(36)}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "flags tampered", opts: smbtest.Options{EncryptData: true, MutateWire: flipWire(42)}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "session id tampered", opts: smbtest.Options{EncryptData: true, MutateWire: flipWire(44)}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "ciphertext tampered", opts: smbtest.Options{EncryptData: true, MutateWire: flipWire(60)}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "CCM tag tampered", opts: smbtest.Options{Dialects: v30, EncryptData: true, MutateWire: flipWire(4)}, wantCipher: wire.CipherAES128CCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "inner session id differs", opts: smbtest.Options{EncryptData: true, Mutate: mutateTreeConnect(func(b []byte) { b[40] ^= 1 })}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "nested transform", opts: smbtest.Options{EncryptData: true, Mutate: mutateTreeConnect(func(b []byte) { b[0] = 0xFD })}, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
		{name: "plaintext answer", opts: smbtest.Options{EncryptData: true}, plainResp: true, wantCipher: wire.CipherAES128GCM, sessEnc: true, wantTree: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.opts.Shares = testShares
			tt.opts.Credits = 8
			tt.opts.Users = map[string]string{"alice": alice.Password}
			if tt.plainResp {
				plaintextAnswers(&tt.opts)
			}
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
			if s.Cipher != tt.wantCipher || s.Encrypted != tt.sessEnc {
				t.Errorf("cipher %d, encrypted %v; want %d, %v", s.Cipher, s.Encrypted, tt.wantCipher, tt.sessEnc)
			}
			tr, err := s.TreeConnect(ctx, "server", "share")
			if !errors.Is(err, tt.wantTree) {
				t.Fatalf("TreeConnect = %v, want %v", err, tt.wantTree)
			}
			if err != nil {
				if errors.Is(err, ErrProtocol) {
					<-c.Done()
					if _, err := s.TreeConnect(ctx, "server", "share"); err == nil {
						t.Error("connection still usable after a bad transform")
					}
				}
				return
			}
			if tr.Encrypted != tt.treeEnc {
				t.Errorf("tree encrypted %v, want %v", tr.Encrypted, tt.treeEnc)
			}
			echo := echoReq()
			echo.SessionID = s.ID
			if _, err := c.Compound(ctx, echo); err != nil {
				t.Fatalf("echo: %v", err)
			}
			if err := tr.Disconnect(ctx); err != nil {
				t.Fatalf("Disconnect: %v", err)
			}
			if err := s.Logoff(ctx); err != nil {
				t.Fatalf("Logoff: %v", err)
			}
			n := 0
			for _, r := range srv.Requests() {
				if r.SessionID != s.ID || r.Command == uint16(wire.CmdSessionSetup) {
					continue
				}
				n++
				want := tt.sessEnc || (tt.treeEnc && r.TreeID == tr.ID && r.Command != uint16(wire.CmdTreeConnect))
				if r.Encrypted != want {
					t.Errorf("command %d tree %d: encrypted %v, want %v", r.Command, r.TreeID, r.Encrypted, want)
				}
				if r.Encrypted && r.Signed {
					t.Errorf("command %d: encrypted and signed", r.Command)
				}
			}
			if n < 4 {
				t.Errorf("server logged %d requests of the session, want at least 4", n)
			}
		})
	}
}

func TestEncryptionModeText(t *testing.T) {
	t.Parallel()
	for _, m := range []EncryptionMode{EncryptAuto, EncryptOn, EncryptOff} {
		b, err := m.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got EncryptionMode
		if err := got.UnmarshalText(b); err != nil || got != m {
			t.Errorf("%v: round trip gave %v, %v", m, got, err)
		}
	}
	var m EncryptionMode
	if err := m.UnmarshalText([]byte("true")); err == nil {
		t.Error(`"true" accepted`)
	}
	if s := EncryptionMode(9).String(); s != "EncryptionMode(9)" {
		t.Errorf("String = %q", s)
	}
}
