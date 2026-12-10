package smb

import (
	"context"
	"fmt"
	"net"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// probe connects to addr (host:port), negotiates and disconnects. It
// reports what the server selected. serverName goes into the 3.1.1
// NETNAME context; dialects limits the offer (nil offers all).
//
// It is the first step of every connection and, until Dial exists, the
// only thing the live and integration checks can run.
func probe(ctx context.Context, addr, serverName string, dialects []wire.Dialect) (*session.Negotiated, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := session.NewConn(nc, session.Config{Dialects: dialects, ServerName: serverName})
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	n, err := c.Negotiate(ctx)
	if err != nil {
		return nil, fmt.Errorf("smb: probe %s: %w", addr, err)
	}
	return n, nil
}

// cipherName and signingName give the specification's names for the
// algorithm identifiers, for test output.
func cipherName(id uint16) string {
	switch id {
	case wire.CipherNone:
		return "none"
	case wire.CipherAES128CCM:
		return "AES-128-CCM"
	case wire.CipherAES128GCM:
		return "AES-128-GCM"
	case wire.CipherAES256CCM:
		return "AES-256-CCM"
	case wire.CipherAES256GCM:
		return "AES-256-GCM"
	}
	return fmt.Sprintf("cipher(%#04x)", id)
}

func signingName(id uint16) string {
	switch id {
	case wire.SigningHMACSHA256:
		return "HMAC-SHA256"
	case wire.SigningAESCMAC:
		return "AES-CMAC"
	case wire.SigningAESGMAC:
		return "AES-GMAC"
	}
	return fmt.Sprintf("signing(%#04x)", id)
}
