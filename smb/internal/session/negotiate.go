package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// minServerSize is the smallest MaxTransactSize, MaxReadSize or
// MaxWriteSize the client accepts (MS-SMB2 section 3.2.5.2).
const minServerSize = 65536

// saltSize is the length of the pre-authentication salt the client sends.
const saltSize = 32

// Negotiated is the outcome of NEGOTIATE.
type Negotiated struct {
	// Dialect is the dialect the server selected.
	Dialect wire.Dialect

	// serverSecurityMode is the server's SecurityMode field.
	serverSecurityMode uint16

	// ServerCapabilities is the server's Capabilities field.
	ServerCapabilities uint32

	// ServerGUID identifies the server. It is not authenticated.
	ServerGUID [16]byte

	// MaxTransactSize, MaxReadSize and MaxWriteSize are the server's
	// limits in bytes.
	MaxTransactSize uint32
	MaxReadSize     uint32
	MaxWriteSize    uint32

	// SystemTime and ServerStartTime are FILETIME values from the server.
	SystemTime      uint64
	ServerStartTime uint64

	// Cipher is the cipher encryption would use: the 3.1.1 selection
	// (0 when none is shared), AES-128-CCM for 3.0 and 3.0.2 when the
	// server supports encryption, otherwise 0.
	Cipher uint16

	// SigningAlgorithm is the algorithm signing will use: the 3.1.1
	// selection, AES-CMAC for 3.x without one, HMAC-SHA256 for 2.x.
	SigningAlgorithm uint16

	// GSSToken is the server's initial SPNEGO token, possibly empty.
	GSSToken []byte

	// Preauth is the pre-authentication hash after NEGOTIATE (3.1.1
	// only; zero otherwise).
	Preauth smbcrypto.PreauthHash

	// offer is the NEGOTIATE request as sent, which
	// FSCTL_VALIDATE_NEGOTIATE_INFO repeats.
	offer *wire.NegotiateRequest
}

// SigningRequired reports whether the server requires signed messages.
func (n *Negotiated) SigningRequired() bool {
	return n.serverSecurityMode&wire.SigningRequired != 0
}

// SupportsEncryption reports whether encryption can be used on this
// connection (MS-SMB2 section 3.2.5.2).
func (n *Negotiated) SupportsEncryption() bool { return n.Cipher != wire.CipherNone }

// Negotiated returns the result of a successful [Conn.Negotiate], or nil.
func (c *Conn) Negotiated() *Negotiated {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.negotiated
}

// Negotiate sends the SMB2-only NEGOTIATE request (MS-SMB2 section
// 3.2.4.2.2.2) and validates the response (section 3.2.5.2). Any failure
// closes the connection: nothing else may be sent before negotiation.
func (c *Conn) Negotiate(ctx context.Context) (*Negotiated, error) {
	n, err := c.negotiate(ctx)
	if err != nil {
		if !errors.Is(err, ErrClosed) {
			_ = c.fail(err)
		}
		return nil, err
	}
	c.mu.Lock()
	c.negotiated = n
	c.mu.Unlock()
	multi := n.Dialect != wire.Dialect202 && n.ServerCapabilities&wire.CapLargeMTU != 0
	c.multiCredit.Store(multi)
	c.maxFrame.Store(int64(min(c.cfg.maxFrame, frameLimit(n, multi))))
	if multi {
		// Enough ids for MaxInFlight reads of the largest size the
		// server allows, so pipelined reads are not starved.
		per := (min(n.MaxReadSize, maxReadCharge*creditUnit)-1)/creditUnit + 1
		c.target.Store(uint32(min(maxCredits/2, max(minCreditTarget, c.cfg.MaxInFlight*int(per))))) //nolint:gosec // at most maxCredits/2
	}
	return n, nil
}

func (c *Conn) negotiate(ctx context.Context) (*Negotiated, error) {
	req, err := c.negotiateRequest()
	if err != nil {
		return nil, err
	}
	resp, sent, err := c.roundTrip(ctx, &Request{
		Command: wire.CmdNegotiate,
		Body: func(b []byte, base int) ([]byte, error) {
			return wire.AppendNegotiateRequest(b, base, req)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("negotiate: %w", err)
	}
	if resp.Header.Status != wire.StatusSuccess {
		return nil, fmt.Errorf("negotiate: %w", &StatusError{Command: wire.CmdNegotiate, Status: resp.Header.Status})
	}
	r, err := wire.DecodeNegotiateResponse(resp.Msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	n, err := c.checkNegotiateResponse(req, r)
	if err != nil {
		return nil, fmt.Errorf("negotiate: %w", err)
	}
	if n.Dialect == wire.Dialect311 {
		n.Preauth.Add(sent)
		n.Preauth.Add(resp.Msg)
	}
	return n, nil
}

func (c *Conn) negotiateRequest() (*wire.NegotiateRequest, error) {
	dialects := slices.Clone(c.cfg.Dialects)
	slices.Sort(dialects)
	dialects = slices.Compact(dialects)
	for _, d := range dialects {
		if !slices.Contains(AllDialects, d) {
			return nil, fmt.Errorf("smb session: dialect %v not implemented", d)
		}
	}
	req := &wire.NegotiateRequest{
		SecurityMode: wire.SigningEnabled,
		Dialects:     dialects,
	}
	if c.cfg.RequireSigning {
		req.SecurityMode = wire.SigningRequired
	}
	if dialects[len(dialects)-1] != wire.Dialect202 {
		req.ClientGUID = c.cfg.ClientGUID
		if req.ClientGUID == ([16]byte{}) {
			_, _ = rand.Read(req.ClientGUID[:])
		}
	}
	if dialects[len(dialects)-1].Is3() {
		req.Capabilities = wire.CapLargeMTU | wire.CapEncryption
	}
	if dialects[len(dialects)-1] == wire.Dialect311 {
		salt := make([]byte, saltSize)
		_, _ = rand.Read(salt)
		req.Contexts = append(req.Contexts,
			wire.PreauthContext(salt),
			wire.EncryptionContext(c.cfg.Ciphers...),
		)
		if c.cfg.ServerName != "" {
			req.Contexts = append(req.Contexts, wire.NetnameContext(c.cfg.ServerName))
		}
		req.Contexts = append(req.Contexts, wire.SigningContext(c.cfg.SigningAlgorithms...))
	}
	return req, nil
}

// checkNegotiateResponse applies the client rules of MS-SMB2 section
// 3.2.5.2 that do not need state from earlier connections.
func (c *Conn) checkNegotiateResponse(req *wire.NegotiateRequest, r *wire.NegotiateResponse) (*Negotiated, error) {
	if r.Dialect == wire.DialectWildcard {
		// Only sent in answer to an SMB1 multi-protocol negotiate, which
		// this client never sends.
		return nil, fmt.Errorf("%w: wildcard dialect in answer to an SMB2 negotiate", ErrProtocol)
	}
	if !slices.Contains(req.Dialects, r.Dialect) {
		return nil, fmt.Errorf("%w: server chose dialect %v, which was not offered", ErrProtocol, r.Dialect)
	}
	for _, s := range []struct {
		name string
		v    uint32
	}{{"MaxTransactSize", r.MaxTransactSize}, {"MaxReadSize", r.MaxReadSize}, {"MaxWriteSize", r.MaxWriteSize}} {
		if s.v < minServerSize {
			return nil, fmt.Errorf("%w: %s %d is below %d", ErrProtocol, s.name, s.v, minServerSize)
		}
	}
	n := &Negotiated{
		Dialect:            r.Dialect,
		serverSecurityMode: r.SecurityMode,
		ServerCapabilities: r.Capabilities,
		ServerGUID:         r.ServerGUID,
		MaxTransactSize:    r.MaxTransactSize,
		MaxReadSize:        r.MaxReadSize,
		MaxWriteSize:       r.MaxWriteSize,
		SystemTime:         r.SystemTime,
		ServerStartTime:    r.ServerStartTime,
		GSSToken:           bytes.Clone(r.SecurityBuffer),
		SigningAlgorithm:   wire.SigningHMACSHA256,
		offer:              req,
	}
	switch {
	case r.Dialect == wire.Dialect311:
		n.SigningAlgorithm = wire.SigningAESCMAC
		if err := checkContexts(req, r, n); err != nil {
			return nil, err
		}
	case r.Dialect.Is3():
		n.SigningAlgorithm = wire.SigningAESCMAC
		if r.Capabilities&wire.CapEncryption != 0 {
			n.Cipher = wire.CipherAES128CCM
		}
	}
	return n, nil
}

// checkContexts validates the 3.1.1 negotiate context list against what
// the client offered and fills in the selections.
func checkContexts(req *wire.NegotiateRequest, r *wire.NegotiateResponse, n *Negotiated) error {
	offered := func(typ uint16) []uint16 {
		for _, c := range req.Contexts {
			if c.Type == typ {
				ids, _ := wire.ParseIDList(c.Data)
				return ids
			}
		}
		return nil
	}
	seen := map[uint16]int{}
	for _, ctx := range r.Contexts {
		seen[ctx.Type]++
		if seen[ctx.Type] > 1 && ctx.Type != wire.CtxNetname && isKnownContext(ctx.Type) {
			return fmt.Errorf("%w: more than one negotiate context of type %#04x", ErrProtocol, ctx.Type)
		}
		switch ctx.Type {
		case wire.CtxPreauthIntegrity:
			algs, _, err := wire.ParsePreauth(ctx.Data)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrProtocol, err)
			}
			if len(algs) != 1 || algs[0] != wire.HashSHA512 {
				return fmt.Errorf("%w: pre-authentication hash algorithms %v", ErrProtocol, algs)
			}
		case wire.CtxEncryption:
			ids, err := wire.ParseIDList(ctx.Data)
			if err != nil {
				return fmt.Errorf("%w: encryption context: %w", ErrProtocol, err)
			}
			if len(ids) != 1 || (ids[0] != wire.CipherNone && !slices.Contains(offered(wire.CtxEncryption), ids[0])) {
				return fmt.Errorf("%w: server selected ciphers %v", ErrProtocol, ids)
			}
			n.Cipher = ids[0]
		case wire.CtxSigning:
			ids, err := wire.ParseIDList(ctx.Data)
			if err != nil {
				return fmt.Errorf("%w: signing context: %w", ErrProtocol, err)
			}
			if len(ids) != 1 || !slices.Contains(offered(wire.CtxSigning), ids[0]) {
				return fmt.Errorf("%w: server selected signing algorithms %v", ErrProtocol, ids)
			}
			n.SigningAlgorithm = ids[0]
		case wire.CtxCompression:
			// Not offered, so the only acceptable answer is "NONE".
			algs, _, err := wire.ParseCompression(ctx.Data)
			if err != nil {
				return fmt.Errorf("%w: compression context: %w", ErrProtocol, err)
			}
			if len(algs) != 1 || algs[0] != wire.CompressionNone {
				return fmt.Errorf("%w: server selected compression %v, which was not offered", ErrProtocol, algs)
			}
		case wire.CtxRDMATransform:
			// Not offered: any transform exceeds the zero sent.
			if _, err := wire.ParseRDMATransforms(ctx.Data); err != nil {
				return fmt.Errorf("%w: RDMA context: %w", ErrProtocol, err)
			}
			return fmt.Errorf("%w: server selected RDMA transforms, which were not offered", ErrProtocol)
		case wire.CtxTransport:
			// Only meaningful over QUIC; check the size and ignore it.
			if len(ctx.Data) < 4 {
				return fmt.Errorf("%w: transport context of %d bytes", ErrProtocol, len(ctx.Data))
			}
		}
		// Other context types are ignored (section 3.2.5.2).
	}
	if seen[wire.CtxPreauthIntegrity] != 1 {
		return fmt.Errorf("%w: %d pre-authentication contexts, want exactly 1", ErrProtocol, seen[wire.CtxPreauthIntegrity])
	}
	return nil
}

func isKnownContext(typ uint16) bool {
	switch typ {
	case wire.CtxPreauthIntegrity, wire.CtxEncryption, wire.CtxCompression,
		wire.CtxRDMATransform, wire.CtxSigning, wire.CtxTransport:
		return true
	}
	return false
}
