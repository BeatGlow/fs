package smbtest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

// Options configures a Server. Zero values select the defaults noted.
type Options struct {
	// Dialects lists the dialects the server implements. It answers with
	// the greatest one the client also offers. Default: 2.0.2, 2.1, 3.0,
	// 3.0.2 and 3.1.1. Values other than those five are rejected.
	Dialects []uint16

	// SigningRequired sets SMB2_NEGOTIATE_SIGNING_REQUIRED in the
	// response's SecurityMode. SMB2_NEGOTIATE_SIGNING_ENABLED is always set.
	SigningRequired bool

	// Capabilities are the global capabilities the server has. Each
	// response carries the subset that [MS-SMB2] 3.3.5.4 allows for the
	// selected dialect and the client's own capabilities. Default:
	// CapLargeMTU | CapEncryption (encryption is only announced for 3.0 and
	// 3.0.2, and only to clients that set it).
	Capabilities uint32

	// Ciphers is the server's cipher preference for 3.1.1. The first one
	// the client also offered is selected; with none in common the
	// response names cipher 0. Default: AES-128-GCM, AES-128-CCM,
	// AES-256-GCM, AES-256-CCM.
	Ciphers []uint16

	// SigningAlgorithms is the server's signing algorithm preference for
	// 3.1.1. The first one the client also offered is selected; with none
	// in common the server selects AES-CMAC as 3.3.5.4 requires. A client
	// that sends no SMB2_SIGNING_CAPABILITIES context gets none back.
	// Default: AES-GMAC, AES-CMAC, HMAC-SHA256.
	SigningAlgorithms []uint16

	// MaxTransactSize is the response's MaxTransactSize in bytes.
	// Default: 1 MiB.
	MaxTransactSize uint32

	// MaxReadSize is the response's MaxReadSize in bytes. Default: 1 MiB.
	MaxReadSize uint32

	// MaxWriteSize is the response's MaxWriteSize in bytes. Default: 1 MiB.
	MaxWriteSize uint32

	// SecurityBuffer is the GSS token returned in the negotiate response.
	// Default: empty. At most 65535 bytes.
	SecurityBuffer []byte

	// ServerGUID is the response's ServerGuid. Default: a fixed non-zero
	// test value, DefaultServerGUID.
	ServerGUID [16]byte

	// Credits is the CreditResponse granted on each response. Default: 1.
	Credits uint16

	// Mutate, if set, is called with every complete encoded response
	// message (header and body, without the 4-byte transport header)
	// before it is framed. Its result is sent instead; it may modify,
	// extend or truncate the slice. It is called from connection
	// goroutines and must be safe for concurrent use if several
	// connections are open.
	Mutate func(resp []byte) []byte

	// RawResponse, if set, is sent verbatim in place of every response the
	// server would send. It must already include the 4-byte transport
	// header. Mutate is not called.
	RawResponse []byte

	// Status, if non-zero, makes the server answer every NEGOTIATE request
	// with an SMB2 ERROR response carrying this status instead of a
	// NEGOTIATE response. The connection stays unnegotiated.
	Status uint32
}

// DefaultServerGUID is the ServerGuid sent when Options.ServerGUID is zero.
var DefaultServerGUID = [16]byte{
	0x53, 0x4d, 0x42, 0x54, 0x45, 0x53, 0x54, 0x01,
	0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
}

// resolved returns a copy of o with defaults applied, or an error if an
// option is invalid.
func (o Options) resolved() (Options, error) {
	if o.Dialects == nil {
		o.Dialects = []uint16{Dialect202, Dialect210, Dialect300, Dialect302, Dialect311}
	}
	for _, d := range o.Dialects {
		switch d {
		case Dialect202, Dialect210, Dialect300, Dialect302, Dialect311:
		default:
			return Options{}, fmt.Errorf("smbtest: unknown dialect %#04x", d)
		}
	}
	if o.Capabilities == 0 {
		o.Capabilities = CapLargeMTU | CapEncryption
	}
	if o.Ciphers == nil {
		o.Ciphers = []uint16{CipherAES128GCM, CipherAES128CCM, CipherAES256GCM, CipherAES256CCM}
	}
	if o.SigningAlgorithms == nil {
		o.SigningAlgorithms = []uint16{SigningAESGMAC, SigningAESCMAC, SigningHMACSHA256}
	}
	if o.MaxTransactSize == 0 {
		o.MaxTransactSize = 1 << 20
	}
	if o.MaxReadSize == 0 {
		o.MaxReadSize = 1 << 20
	}
	if o.MaxWriteSize == 0 {
		o.MaxWriteSize = 1 << 20
	}
	if len(o.SecurityBuffer) > 0xFFFF {
		return Options{}, errors.New("smbtest: SecurityBuffer longer than 65535 bytes")
	}
	if o.ServerGUID == [16]byte{} {
		o.ServerGUID = DefaultServerGUID
	}
	if o.Credits == 0 {
		o.Credits = 1
	}
	return o, nil
}

// Request is one request the server received.
type Request struct {
	// Command is the header's Command field.
	Command uint16

	// MessageID is the header's MessageId field.
	MessageID uint64

	// Raw is the full request message (header and body) as received,
	// without the transport header.
	Raw []byte
}

// Server is an in-process SMB2 server on a loopback TCP port. It answers
// SMB2 NEGOTIATE requests and fails every other command with
// STATUS_NOT_SUPPORTED. Its methods are safe for concurrent use.
//
// Each connection follows [MS-SMB2] 3.3.5.2: frames with a non-zero first
// byte, a length over 1 MiB or an invalid SMB2 header close the connection
// without a reply. A request other than NEGOTIATE before a successful
// negotiation, or a second NEGOTIATE after one (3.3.5.4), is logged and then
// closes the connection without a reply. Compounded requests are not
// split: NextCommand is ignored and the first command is answered.
type Server struct {
	opts Options
	ln   net.Listener
	wg   sync.WaitGroup

	closeOnce sync.Once

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	log    []Request
}

// NewServer starts a server listening on 127.0.0.1 on a free port. Close
// stops it.
func NewServer(opts Options) (*Server, error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{opts: o, ln: ln, conns: map[net.Conn]struct{}{}}
	s.wg.Go(s.acceptLoop)
	return s, nil
}

// Addr returns the server's address as host:port.
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// Close stops the listener, closes all connections and waits for the
// server's goroutines to return. Calling it again does nothing and returns
// nil.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.ln.Close()
		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return err
}

// Requests returns a copy of the requests received so far, in arrival order
// across all connections.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Request, len(s.log))
	for i, r := range s.log {
		r.Raw = bytes.Clone(r.Raw)
		out[i] = r
	}
	return out
}

// acceptLoop runs until the listener is closed.
func (s *Server) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.wg.Go(func() { s.serveConn(c) })
		s.mu.Unlock()
	}
}

// serveConn answers requests on c until it fails or is closed.
func (s *Server) serveConn(c net.Conn) {
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	negotiated := false
	var hdr [transportHeaderSize]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		// 2.1: Zero, then a 3-byte big-endian length.
		if hdr[0] != 0 {
			return
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if n > maxFrame {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		h, ok := parseHeader(msg)
		if !ok {
			return
		}
		s.record(h, msg)

		var resp []byte
		switch {
		case h.command == commandNegotiate && !negotiated:
			if s.opts.Status != 0 {
				resp = errorResponse(msg, h, s.opts.Status, s.opts.Credits)
				break
			}
			r := s.opts.negotiate(msg, time.Now())
			if r.status != 0 {
				resp = errorResponse(msg, h, r.status, s.opts.Credits)
				break
			}
			negotiated = true
			resp = responseHeader(msg, h, 0, s.opts.Credits)
			clear(resp[36:48]) // 2.2.1: TreeId and SessionId are 0
			resp = append(resp, r.body...)
		case !negotiated, h.command == commandNegotiate:
			// 3.3.5.2.2 and 3.3.5.4: disconnect without a reply.
			return
		default:
			resp = errorResponse(msg, h, StatusNotSupported, s.opts.Credits)
		}
		if err := s.send(c, resp); err != nil {
			return
		}
	}
}

// record appends a request to the op log.
func (s *Server) record(h header, msg []byte) {
	s.mu.Lock()
	s.log = append(s.log, Request{Command: h.command, MessageID: h.messageID, Raw: msg})
	s.mu.Unlock()
}

// send frames resp per 2.1 and writes it, after applying the fault options.
func (s *Server) send(c net.Conn, resp []byte) error {
	if s.opts.RawResponse != nil {
		_, err := c.Write(s.opts.RawResponse)
		return err
	}
	if s.opts.Mutate != nil {
		resp = s.opts.Mutate(slices.Clone(resp))
	}
	if len(resp) > 0xFFFFFF {
		return errors.New("smbtest: response longer than the transport allows")
	}
	// 2.1: the first byte is zero and the low 24 bits of a big-endian
	// uint32 carry the length, which was checked above.
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, transportHeaderSize+len(resp)), uint32(len(resp))) //nolint:gosec // checked above
	_, err := c.Write(append(frame, resp...))
	return err
}
