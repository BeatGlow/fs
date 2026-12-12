package smbtest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// Options configures a [Server]. Zero values select the defaults noted.
type Options struct {
	// Dialects lists the dialects the server implements. It answers with
	// the greatest one the client also offers. Default: 2.0.2, 2.1, 3.0,
	// 3.0.2 and 3.1.1. Values other than those five are rejected.
	Dialects []uint16

	// SigningRequired sets SMB2_NEGOTIATE_SIGNING_REQUIRED in the
	// response's SecurityMode and requires signed requests on every user
	// session ([MS-SMB2] 3.3.5.5.3 step 5); anonymous and guest sessions
	// stay unsigned. A user session also requires signing when the client
	// sets SMB2_NEGOTIATE_SIGNING_REQUIRED in its SESSION_SETUP request.
	// SMB2_NEGOTIATE_SIGNING_ENABLED is always set.
	SigningRequired bool

	// Capabilities are the global capabilities the server has. Each
	// response carries the subset that [MS-SMB2] 3.3.5.4 allows for the
	// selected dialect and the client's own capabilities. Default:
	// CapLargeMTU | [CapEncryption] (encryption is only announced for 3.0 and
	// 3.0.2, and only to clients that set it).
	Capabilities uint32

	// Ciphers is the server's cipher preference for 3.1.1. The first one
	// the client also offered is selected; with none in common the
	// response names cipher 0 and the connection cannot encrypt. On 3.0
	// and 3.0.2 encryption is announced only if the list holds
	// AES-128-CCM. Default: AES-128-GCM, AES-128-CCM, AES-256-GCM,
	// AES-256-CCM. An empty non-nil list disables encryption. Values other
	// than [CipherAES128CCM], [CipherAES128GCM], [CipherAES256CCM] and
	// CipherAES256GCM are rejected.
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
	// test value, [DefaultServerGUID].
	ServerGUID [16]byte

	// Credits is the number of credits (message IDs) the server grants on
	// each response that grants any: every synchronous response, the
	// NEGOTIATE response and the interim response of a pending request
	// (see Pend). The final response of a pending request and the
	// STATUS_CANCELLED response of a cancelled one grant none ([MS-SMB2]
	// 3.3.4.3). The CreditRequest the client sends is ignored. A request
	// uses one message ID, or CreditCharge of them on a connection with
	// multi-credit support, and CANCEL uses none. Grants are cut so the
	// client never holds more than MaxCredits unused IDs, and raised to 1
	// when it would otherwise hold none (3.3.1.2). Default: 1.
	Credits uint16

	// MaxCredits is the most message IDs the client may hold at once:
	// granted and not yet used, counting from the NEGOTIATE response,
	// whose grant starts the window. The server never grants beyond it,
	// and a request whose MessageId range is outside the IDs granted
	// closes the connection (3.3.5.2.3). Default: 8192.
	MaxCredits uint16

	// OmitMechListMIC, if set, completes a user logon without the
	// server's SPNEGO mechListMIC, even when the client sent one, as the
	// macOS SMB server does (RFC 4178 section 5 c) III). The client's
	// mechListMIC is still checked.
	OmitMechListMIC bool

	// RequestMIC, if set, answers the client's optimistic NTLM token with
	// negState request-mic instead of accept-incomplete (RFC 4178 section
	// 5), which makes the server's mechListMIC mandatory for the client.
	RequestMIC bool

	// OmitFinalToken, if set, sends the final SESSION_SETUP response with
	// an empty security buffer, which MS-SMB2 section 3.2.5.3.1 allows; the
	// mechListMIC that would have gone in it is not sent.
	OmitFinalToken bool

	// Pend, if set, is called with every request that arrives alone in its
	// frame and passes the checks before processing (sequence window,
	// signature, Fail), except SESSION_SETUP and CANCEL; requests in a
	// compound chain are never pended. A zero result answers the request
	// normally. A positive one makes it asynchronous ([MS-SMB2] 3.3.4.2):
	// the server sends an interim response at once, an ERROR response with
	// STATUS_PENDING, SMB2_FLAGS_ASYNC_COMMAND, a fresh non-zero AsyncId
	// and the request's credit grant, unsigned as 3.3.4.2 recommends and
	// encrypted under the rules of 3.3.4.1.4. After the duration it
	// processes the request and sends the final response with the same
	// AsyncId, the ASYNC flag and no credits, signed and encrypted as a
	// synchronous response would be. A negative result pends the request
	// until an SMB2 CANCEL names it; it is never processed. Meanwhile the
	// server goes on serving the connection. A CANCEL that names a pending
	// request by AsyncId (ASYNC flag set) or by MessageId, from the same
	// session, answers it at once with STATUS_CANCELLED (3.3.5.16) and
	// drops its delayed completion. Pending requests are dropped when the
	// connection ends or the server closes. Pend is called from connection
	// goroutines and must be safe for concurrent use if several
	// connections are open.
	Pend func(r Request) time.Duration

	// Mutate, if set, is called with every complete encoded response
	// message (header and body, without the 4-byte transport header)
	// before it is framed. A compounded response is passed as one slice
	// holding the whole chain. A signed response is passed after signing;
	// a response that is to be encrypted is passed in the clear, before
	// encryption. Its result is sent (or encrypted) instead; it may
	// modify, extend or truncate the slice. It is called from connection
	// goroutines and must be safe for concurrent use if several
	// connections are open.
	Mutate func(resp []byte) []byte

	// MutateWire, if set, is called with every encrypted response: the
	// whole TRANSFORM_HEADER followed by the ciphertext, without the
	// 4-byte transport header, after Mutate and encryption. Its result is
	// framed and sent instead, so tests can damage the tag, nonce,
	// SessionId or ciphertext. Unencrypted responses do not pass through
	// it. The concurrency rules of Mutate apply.
	MutateWire func(frame []byte) []byte

	// EncryptData is the server's global EncryptData ([MS-SMB2] 3.3.3).
	// On a 3.x connection that can encrypt, a user session gets
	// SMB2_SESSION_FLAG_ENCRYPT_DATA in its final SESSION_SETUP response,
	// Session.EncryptData and no Session.SigningRequired (3.3.5.5.3 step
	// 10); from then on every request of the session must arrive encrypted
	// or fails with STATUS_ACCESS_DENIED (3.3.5.2.9), and every response
	// but SESSION_SETUP is encrypted (3.3.4.1.4). Anonymous and guest
	// sessions have no keys and are never encrypted. Unless
	// AllowUnencrypted is set, SESSION_SETUP fails with
	// STATUS_ACCESS_DENIED on a 2.x connection or a 3.x connection without
	// a cipher (3.3.5.5 steps 1 and 2).
	EncryptData bool

	// EncryptShares lists the shares, matched ignoring case, that have
	// Share.EncryptData: on 3.x their TREE_CONNECT response sets
	// SMB2_SHAREFLAG_ENCRYPT_DATA (3.3.5.7), requests on their tree
	// connects that arrive unencrypted fail with STATUS_ACCESS_DENIED
	// (3.3.5.2.11) and the responses to them are encrypted if the session
	// has keys (3.3.4.1.4). Unless AllowUnencrypted is set, a TREE_CONNECT
	// to one of them on a connection without a cipher, 2.x included, fails
	// with STATUS_ACCESS_DENIED.
	EncryptShares []string

	// AllowUnencrypted clears RejectUnencryptedAccess ([MS-SMB2] 3.3.3),
	// which is set by default as on Windows (<227>). With it, EncryptData
	// no longer marks sessions for encryption or locks out clients that
	// cannot encrypt, and on a server without 3.1.1 among Dialects,
	// EncryptShares only sets the share flag. A server that implements
	// 3.1.1 still requires encryption on EncryptShares from connections
	// that can encrypt, as 3.3.5.2.11 says.
	AllowUnencrypted bool

	// RawResponse, if set, is sent verbatim in place of every response the
	// server would send. It must already include the 4-byte transport
	// header. Mutate is not called.
	RawResponse []byte

	// Status, if non-zero, makes the server answer every NEGOTIATE request
	// with an SMB2 ERROR response carrying this status instead of a
	// NEGOTIATE response. The connection stays unnegotiated.
	Status uint32

	// Shares maps share names to their contents. A TREE_CONNECT to
	// \\host\NAME connects to the share whose key matches NAME ignoring
	// case; the host part is not checked. Default: no shares. A key that
	// matches IPC$ is rejected: every server has an IPC$ pipe share, open
	// to every session unless DenyAnonymousIPC or ShareUsers say otherwise,
	// whose one pipe, srvsvc, serves share enumeration (see the package
	// documentation).
	Shares map[string]fs.FS

	// ShareList, if non-nil, is the list NetrShareEnum returns at level 1,
	// in order, so that tests can list shares that do not exist, hidden
	// shares such as secret$, printers or odd names. Default: one
	// STypeDiskTree entry with an empty remark per Shares key, sorted by
	// name, then IPC$ as [STypeIPC] | [STypeSpecial] with the remark
	// "IPC Service". An empty non-nil list returns no shares.
	ShareList []ShareInfo

	// DenyShareEnum makes a CREATE of the srvsvc pipe fail with
	// STATUS_ACCESS_DENIED, like a server that forbids share enumeration.
	DenyShareEnum bool

	// DenyAnonymousIPC makes a TREE_CONNECT to IPC$ by an anonymous session
	// fail with STATUS_ACCESS_DENIED. Guest sessions are not affected.
	DenyAnonymousIPC bool

	// RPCMaxFrag, if non-zero, caps the size in bytes of the DCE/RPC
	// fragments the server sends on the srvsvc pipe below what the client
	// can receive (max_recv_frag of its bind), to make responses span
	// several fragments. The bind_ack announces the cap as max_xmit_frag.
	// Default 0: the server sends fragments of up to the client's
	// max_recv_frag, at most 4280 bytes. Values below 32 are rejected.
	RPCMaxFrag uint16

	// MutateRPC, if set, is called with every DCE/RPC PDU the server
	// writes to the srvsvc pipe, after fragmentation and before the PDU is
	// queued for reading. Its result is queued instead; it may modify,
	// extend or truncate the slice, and an empty result queues nothing.
	// The concurrency rules of Mutate apply.
	MutateRPC func(pdu []byte) []byte

	// DenyAnonymous makes an anonymous NTLM AUTHENTICATE fail with
	// STATUS_ACCESS_DENIED instead of creating a null session.
	DenyAnonymous bool

	// Users maps user names to passwords for NTLMv2 logons. Names match
	// ignoring case; the NTLM domain the client sends is accepted whatever
	// it is. A wrong password, or an unknown user without MapToGuest, fails
	// with STATUS_LOGON_FAILURE. Default: no users, so only anonymous (and
	// with MapToGuest, guest) logons succeed.
	Users map[string]string

	// TargetName, if set, is the SPN a user logon must name: the client's
	// NTLMv2 response must carry an MsvAvTargetName equal to it, or the
	// logon fails with STATUS_LOGON_FAILURE ([MS-NLMP] 3.2.5.1.2). Default:
	// any target name, or none, is accepted.
	TargetName string

	// MapToGuest logs an unknown user on as Guest ([MS-NLMP] 3.2.5.1.2):
	// the SESSION_SETUP response sets SMB2_SESSION_FLAG_IS_GUEST and the
	// session has no signing key. A known user with a wrong password still
	// fails.
	MapToGuest bool

	// ShareUsers maps share names (matched ignoring case) to the users
	// allowed to connect to them. A share without an entry is open to every
	// session, anonymous and guest included; a share with an entry is open
	// only to the users it lists (matched ignoring case), never to
	// anonymous or guest sessions. Others get STATUS_ACCESS_DENIED at
	// TREE_CONNECT.
	ShareUsers map[string][]string

	// HideDeniedShares answers a TREE_CONNECT that ShareUsers denies with
	// STATUS_BAD_NETWORK_NAME instead of STATUS_ACCESS_DENIED, as some NAS
	// servers do for users who may not enter the share's directory.
	HideDeniedShares bool

	// BadValidateNegotiate makes the FSCTL_VALIDATE_NEGOTIATE_INFO response
	// name a dialect other than the negotiated one, to test a client's
	// downgrade detection ([MS-SMB2] 3.2.5.14.12).
	BadValidateNegotiate bool

	// DirBatch, if positive, caps the number of entries in one
	// QUERY_DIRECTORY response, to force clients to page. Default: no cap
	// beyond OutputBufferLength.
	DirBatch int

	// ZeroFileIDs reports 0 as every file's IndexNumber
	// (FileInternalInformation) and as the FileId of directory entries,
	// like a server without file IDs. CREATE FileIds are not affected.
	ZeroFileIDs bool

	// ZeroChangeTime reports 0 as every file's ChangeTime.
	ZeroChangeTime bool

	// VolumeSerial is the VolumeSerialNumber of FileFsVolumeInformation.
	// Default: DefaultVolumeSerial.
	VolumeSerial uint32

	// Fail, if set, is called with every request after it is logged and
	// its MessageId is checked. A non-zero result makes the server answer
	// the request with an SMB2 ERROR response carrying that status instead
	// of processing it. It is called from connection goroutines and must be
	// safe for concurrent use if several connections are open.
	Fail func(r Request) uint32
}

// DefaultVolumeSerial is the VolumeSerialNumber reported when
// Options.VolumeSerial is zero.
const DefaultVolumeSerial uint32 = 0x534D4254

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
	for _, c := range o.Ciphers {
		if c < CipherAES128CCM || c > CipherAES256GCM {
			return Options{}, fmt.Errorf("smbtest: unknown cipher %#04x", c)
		}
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
	if o.MaxCredits == 0 {
		o.MaxCredits = 8192
	}
	if o.VolumeSerial == 0 {
		o.VolumeSerial = DefaultVolumeSerial
	}
	for name := range o.Shares {
		if strings.EqualFold(name, ipcShare) {
			return Options{}, errors.New("smbtest: Shares must not hold IPC$")
		}
	}
	if o.RPCMaxFrag != 0 && o.RPCMaxFrag < rpcResponseSize+8 {
		return Options{}, fmt.Errorf("smbtest: RPCMaxFrag %d below %d", o.RPCMaxFrag, rpcResponseSize+8)
	}
	return o, nil
}

// Request is one request the server received. Fields that do not apply to
// the command, or that the request was too short to carry, are zero.
type Request struct {
	// Command is the header's Command field.
	Command uint16

	// MessageID is the header's MessageId field.
	MessageID uint64

	// AsyncID is the header's AsyncId field for a CANCEL request with
	// SMB2_FLAGS_ASYNC_COMMAND set, and 0 for any other request.
	AsyncID uint64

	// Raw is the request message (header and body) as received, without
	// the transport header. For a compounded request it is this request's
	// part of the frame, up to the next header.
	Raw []byte

	// Conn is the index of the connection the request arrived on, counting
	// accepted connections from 0.
	Conn int

	// Frame is the index of the transport frame on its connection, from 0.
	// Compounded requests share one Frame.
	Frame int

	// SessionID and TreeID are the header's SessionId and TreeId as sent.
	// In a related compound chain they may be placeholders.
	SessionID uint64

	// TreeID is the header's TreeId as sent (0 for an ASYNC header).
	TreeID uint32

	// Related reports SMB2_FLAGS_RELATED_OPERATIONS in the header.
	Related bool

	// Signed reports SMB2_FLAGS_SIGNED in the header.
	Signed bool

	// SignatureOK reports that the request was signed and its signature
	// verified with the session's key ([MS-SMB2] 3.3.5.2.4). It is false
	// for encrypted requests, whose signatures are not checked.
	SignatureOK bool

	// Encrypted reports that the request arrived in a TRANSFORM_HEADER
	// that decrypted and verified with its session's key
	// (Request.IsEncrypted of [MS-SMB2] 3.3.5.2). Raw is then the
	// decrypted request.
	Encrypted bool

	// MechListMIC reports, for a SESSION_SETUP request, that its SPNEGO
	// NegTokenResp carried a mechListMIC (RFC 4178 4.2.2).
	MechListMIC bool

	// Name is the CREATE file name, decoded from UTF-16.
	Name string

	// DesiredAccess is the CREATE DesiredAccess.
	DesiredAccess uint32

	// ShareAccess is the CREATE ShareAccess.
	ShareAccess uint32

	// CreateDisposition is the CREATE CreateDisposition.
	CreateDisposition uint32

	// CreateOptions is the CREATE CreateOptions.
	CreateOptions uint32

	// OplockLevel is the CREATE RequestedOplockLevel.
	OplockLevel uint8

	// ImpersonationLevel is the CREATE ImpersonationLevel.
	ImpersonationLevel uint32

	// CreateContexts is the number of create contexts in a CREATE request.
	// The server ignores them.
	CreateContexts int

	// InfoType is the QUERY_INFO InfoType.
	InfoType uint8

	// InfoClass is the QUERY_INFO FileInfoClass or the QUERY_DIRECTORY
	// FileInformationClass.
	InfoClass uint8

	// Pattern is the QUERY_DIRECTORY search pattern, decoded from UTF-16.
	Pattern string

	// Flags is the QUERY_DIRECTORY Flags field.
	Flags uint8

	// Offset is the READ Offset.
	Offset uint64

	// Length is the READ Length or the CHANGE_NOTIFY OutputBufferLength.
	Length uint32

	// NotifyFlags is the CHANGE_NOTIFY Flags field.
	NotifyFlags uint16

	// CompletionFilter is the CHANGE_NOTIFY CompletionFilter.
	CompletionFilter uint32

	// CtlCode is the IOCTL CtlCode.
	CtlCode uint32

	// Path is the TREE_CONNECT path, decoded from UTF-16.
	Path string

	// IPC reports that the request's TreeId (the previous operation's in a
	// related compound chain) named a tree connect to IPC$ when the request
	// arrived.
	IPC bool
}

// Server is an in-process SMB2 server on a loopback TCP port that serves
// Options.Shares read-only to anonymous, guest and NTLMv2 user sessions.
// Its methods are safe for concurrent use.
//
// Each connection follows [MS-SMB2] 3.3.5.2: frames with a non-zero first
// byte, a length over 1 MiB or an invalid SMB2 header close the connection
// without a reply. A request other than NEGOTIATE before a successful
// negotiation, or a second NEGOTIATE after one (3.3.5.4), is logged and then
// closes the connection without a reply, and so does a request whose
// MessageId range is outside the sequence window or already used
// (3.3.5.2.3). See the package documentation for the commands it answers.
type Server struct {
	opts Options
	ln   net.Listener
	wg   sync.WaitGroup

	closeOnce sync.Once

	mu      sync.Mutex
	closed  bool
	conns   map[net.Conn]struct{}
	nconns  int
	log     []Request
	nextIDs uint64 // session and persistent file IDs, unique across connections

	notifyMu sync.Mutex // guards notifies; taken after a conn's mu, never before
	notifies []*notifyWait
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
// server's goroutines to return, those of pending requests included. Calling it again does nothing and returns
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

// DropConnections closes every open connection, as a server restart or a
// network failure would, and keeps listening. It returns how many it
// closed.
func (s *Server) DropConnections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
	return len(s.conns)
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
		cn := &conn{s: s, nc: c, index: s.nconns, done: make(chan struct{}), sessions: map[uint64]*session{}}
		s.nconns++
		s.wg.Go(func() { s.serveConn(cn) })
		s.mu.Unlock()
	}
}

// serveConn runs one connection until it fails or is closed.
func (s *Server) serveConn(c *conn) {
	defer func() {
		_ = c.nc.Close()
		c.end()
		s.mu.Lock()
		delete(s.conns, c.nc)
		s.mu.Unlock()
	}()
	c.serve()
}

// record appends a request to the op log and returns the logged entry.
func (s *Server) record(connIndex, frame int, h header, msg []byte, sigOK, encrypted, ipc bool) Request {
	r := decodeRequest(h, msg)
	r.Conn, r.Frame, r.SignatureOK, r.Encrypted, r.IPC = connIndex, frame, sigOK, encrypted, ipc
	s.mu.Lock()
	s.log = append(s.log, r)
	s.mu.Unlock()
	return r
}

// failHook returns Options.Fail's verdict on r, or 0 without a hook.
func (s *Server) failHook(r Request) uint32 {
	if s.opts.Fail == nil {
		return 0
	}
	r.Raw = bytes.Clone(r.Raw)
	return s.opts.Fail(r)
}

// newID returns a fresh non-zero identifier.
func (s *Server) newID() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextIDs++
	return s.nextIDs
}

// send frames resp per 2.1 and writes it, after applying the fault options.
// If enc is not nil, resp is encrypted with its keys first (3.1.4.3).
func (s *Server) send(c net.Conn, resp []byte, enc *session) error {
	if s.opts.RawResponse != nil {
		_, err := c.Write(s.opts.RawResponse)
		return err
	}
	if s.opts.Mutate != nil {
		resp = s.opts.Mutate(slices.Clone(resp))
	}
	if enc != nil {
		resp = enc.sealer.seal(enc.id, resp)
		if s.opts.MutateWire != nil {
			resp = s.opts.MutateWire(resp)
		}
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
