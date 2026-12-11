package nfs3

import (
	"context"
	"fmt"
	"math"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
)

// PortmapNull calls PMAPPROC_NULL. The [sunrpc.Client] must be configured
// with Prog PMAP_PROG and Vers PMAP_VERS, as for [Getport].
func PortmapNull(ctx context.Context, c *sunrpc.Client) error {
	return c.Call(ctx, PMAPPROC_NULL, nil, nil)
}

// Getport calls PMAPPROC_GETPORT (RFC 1833 section 3.2) and returns the port
// on which the portmapper at c has registered version vers of program prog
// for protocol prot, IPPROTO_TCP or IPPROTO_UDP. Zero means the program is
// not registered; it is not an error. A port above 65535 is [ErrBadReply].
func Getport(ctx context.Context, c *sunrpc.Client, prog, vers, prot uint32) (uint16, error) {
	args := Mapping{Prog: prog, Vers: vers, Prot: prot}
	var reply portReply
	if err := c.Call(ctx, PMAPPROC_GETPORT, &args, &reply); err != nil {
		return 0, err
	}
	return reply.port, nil
}

// portReply decodes the "unsigned int" result of PMAPPROC_GETPORT.
type portReply struct {
	port uint16
}

// UnmarshalXDR implements [xdr.Unmarshaler].
func (r *portReply) UnmarshalXDR(d *xdr.Decoder) error {
	*r = portReply{}
	n, err := d.Uint32()
	if err != nil {
		return fmt.Errorf("port: %w", err)
	}
	if n > math.MaxUint16 {
		return fmt.Errorf("%w: GETPORT returned port %d", ErrBadReply, n)
	}
	r.port = uint16(n)
	return nil
}

// PortRes is the result of PMAPPROC_GETPORT: the bare port number, 0 for
// "not registered". It builds server replies.
type PortRes uint32

// MarshalXDR implements [xdr.Marshaler].
func (p *PortRes) MarshalXDR(e *xdr.Encoder) error {
	e.Uint32(uint32(*p))
	return nil
}
