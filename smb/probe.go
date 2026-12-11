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
// It is the first step of every connection and, until [Dial] exists, the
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
