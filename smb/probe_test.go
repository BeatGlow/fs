package smb

import (
	"errors"
	"testing"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

func TestProbe(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		opts     smbtest.Options
		dialects []wire.Dialect
		want     wire.Dialect
		cipher   string
		signing  string
		wantErr  error
	}{
		{"default", smbtest.Options{}, nil, wire.Dialect311, "AES-128-GCM", "AES-GMAC", nil},
		{"server 2.1 only", smbtest.Options{Dialects: []uint16{0x0210}}, nil, wire.Dialect210, "none", "HMAC-SHA256", nil},
		{"client 3.0 only", smbtest.Options{}, []wire.Dialect{wire.Dialect300}, wire.Dialect300, "AES-128-CCM", "AES-CMAC", nil},
		{"256-bit preferred", smbtest.Options{Ciphers: []uint16{4}, SigningAlgorithms: []uint16{1}}, nil, wire.Dialect311, "AES-256-GCM", "AES-CMAC", nil},
		{"no common dialect", smbtest.Options{Dialects: []uint16{0x0202}}, []wire.Dialect{wire.Dialect311}, 0, "", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := smbtest.NewServer(tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Close() }()
			n, err := probe(t.Context(), srv.Addr(), "fstest", tt.dialects)
			if tt.want == 0 {
				var se *session.StatusError
				if !errors.As(err, &se) || se.Status != wire.StatusNotSupported {
					t.Fatalf("probe = %v, want STATUS_NOT_SUPPORTED", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			if n.Dialect != tt.want || wire.CipherName(n.Cipher) != tt.cipher || wire.SigningName(n.SigningAlgorithm) != tt.signing {
				t.Errorf("probe = %v %s %s, want %v %s %s", n.Dialect, wire.CipherName(n.Cipher), wire.SigningName(n.SigningAlgorithm),
					tt.want, tt.cipher, tt.signing)
			}
		})
	}
	if _, err := probe(t.Context(), "127.0.0.1:1", "", nil); err == nil {
		t.Error("probe of a closed port succeeded")
	}
	if wire.CipherName(9) != "cipher(0x0009)" || wire.SigningName(9) != "signing(0x0009)" {
		t.Error("unknown ids are not shown in hex")
	}
}
