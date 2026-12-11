package wire

import (
	"fmt"
)

// Message is one SFTP packet.
type Message interface {
	// Type returns the packet type byte.
	Type() Type

	encode(e *Encoder)
	decode(d *Decoder)
}

// Header carries the request ID of every packet except INIT and VERSION. It
// is embedded in the message structs.
type Header struct {
	ID uint32
}

// RequestID returns the ID.
func (h *Header) RequestID() uint32 { return h.ID }

// SetRequestID sets the ID.
func (h *Header) SetRequestID(id uint32) { h.ID = id }

// IDer is implemented by messages that carry a request ID.
type IDer interface {
	RequestID() uint32
	SetRequestID(id uint32)
}

// Init is SSH_FXP_INIT, the client's first packet.
type Init struct {
	Version    uint32
	Extensions []Extension
}

// Type implements [Message].
func (*Init) Type() Type { return TypeInit }

func (m *Init) encode(e *Encoder) {
	e.Uint32(m.Version)
	encodeExtensions(e, m.Extensions)
}

func (m *Init) decode(d *Decoder) {
	m.Version = d.Uint32()
	m.Extensions = d.extensionsToEnd()
}

// VersionReply is SSH_FXP_VERSION, the server's answer to INIT.
type VersionReply struct {
	Version    uint32
	Extensions []Extension
}

// Type implements [Message].
func (*VersionReply) Type() Type { return TypeVersion }

func (m *VersionReply) encode(e *Encoder) {
	e.Uint32(m.Version)
	encodeExtensions(e, m.Extensions)
}

func (m *VersionReply) decode(d *Decoder) {
	m.Version = d.Uint32()
	m.Extensions = d.extensionsToEnd()
}

// Extension returns the data of the named extension.
func (m *VersionReply) Extension(name string) (string, bool) {
	for _, x := range m.Extensions {
		if x.Name == name {
			return x.Data, true
		}
	}
	return "", false
}

func encodeExtensions(e *Encoder, xs []Extension) {
	for _, x := range xs {
		e.String(x.Name)
		e.String(x.Data)
	}
}

// Open is SSH_FXP_OPEN.
type Open struct {
	Header
	Path  string
	Flags uint32
	Attrs Attrs
}

// Type implements [Message].
func (*Open) Type() Type { return TypeOpen }

func (m *Open) encode(e *Encoder) {
	e.Uint32(m.ID)
	e.String(m.Path)
	e.Uint32(m.Flags)
	e.Attrs(&m.Attrs)
}

func (m *Open) decode(d *Decoder) {
	m.ID = d.Uint32()
	m.Path = d.String()
	m.Flags = d.Uint32()
	m.Attrs = d.Attrs()
}

// Close is SSH_FXP_CLOSE.
type Close struct {
	Header
	Handle string
}

// Type implements [Message].
func (*Close) Type() Type { return TypeClose }

func (m *Close) encode(e *Encoder) { e.Uint32(m.ID); e.String(m.Handle) }

func (m *Close) decode(d *Decoder) { m.ID = d.Uint32(); m.Handle = d.Handle() }

// Read is SSH_FXP_READ.
type Read struct {
	Header
	Handle string
	Offset uint64
	Len    uint32
}

// Type implements [Message].
func (*Read) Type() Type { return TypeRead }

func (m *Read) encode(e *Encoder) {
	e.Uint32(m.ID)
	e.String(m.Handle)
	e.Uint64(m.Offset)
	e.Uint32(m.Len)
}

func (m *Read) decode(d *Decoder) {
	m.ID = d.Uint32()
	m.Handle = d.Handle()
	m.Offset = d.Uint64()
	m.Len = d.Uint32()
}

// Data is SSH_FXP_DATA.
type Data struct {
	Header
	Data []byte
}

// Type implements [Message].
func (*Data) Type() Type { return TypeData }

func (m *Data) encode(e *Encoder) { e.Uint32(m.ID); e.ByteString(m.Data) }

func (m *Data) decode(d *Decoder) { m.ID = d.Uint32(); m.Data = d.Data() }

// PathRequest is a request that carries one path: LSTAT, STAT, OPENDIR,
// REALPATH or READLINK. Kind selects which.
type PathRequest struct {
	Header
	Kind Type
	Path string
}

// Type implements [Message].
func (m *PathRequest) Type() Type { return m.Kind }

func (m *PathRequest) encode(e *Encoder) { e.Uint32(m.ID); e.String(m.Path) }

func (m *PathRequest) decode(d *Decoder) { m.ID = d.Uint32(); m.Path = d.String() }

// HandleRequest is a request that carries one handle: FSTAT or READDIR.
// (CLOSE has its own type.) Kind selects which.
type HandleRequest struct {
	Header
	Kind   Type
	Handle string
}

// Type implements [Message].
func (m *HandleRequest) Type() Type { return m.Kind }

func (m *HandleRequest) encode(e *Encoder) { e.Uint32(m.ID); e.String(m.Handle) }

func (m *HandleRequest) decode(d *Decoder) { m.ID = d.Uint32(); m.Handle = d.Handle() }

// Extended is SSH_FXP_EXTENDED. Data holds the extension-specific bytes
// that follow the name, verbatim.
type Extended struct {
	Header
	Name string
	Data []byte
}

// Type implements [Message].
func (*Extended) Type() Type { return TypeExtended }

func (m *Extended) encode(e *Encoder) { e.Uint32(m.ID); e.String(m.Name); e.Raw(m.Data) }

func (m *Extended) decode(d *Decoder) { m.ID = d.Uint32(); m.Name = d.String(); m.Data = d.Rest() }

// StatusReply is SSH_FXP_STATUS.
type StatusReply struct {
	Header
	Code    Status
	Message string
	Lang    string
}

// Type implements [Message].
func (*StatusReply) Type() Type { return TypeStatus }

func (m *StatusReply) encode(e *Encoder) {
	e.Uint32(m.ID)
	e.Uint32(uint32(m.Code))
	e.String(m.Message)
	e.String(m.Lang)
}

// decode is lenient about the message and language strings: SFTP version 1
// and 2 servers, and some version 3 servers, omit them.
func (m *StatusReply) decode(d *Decoder) {
	m.ID = d.Uint32()
	m.Code = Status(d.Uint32())
	if d.Remaining() == 0 {
		return
	}
	m.Message = d.String()
	if d.Remaining() == 0 {
		return
	}
	m.Lang = d.String()
}

// HandleReply is SSH_FXP_HANDLE.
type HandleReply struct {
	Header
	Handle string
}

// Type implements [Message].
func (*HandleReply) Type() Type { return TypeHandle }

func (m *HandleReply) encode(e *Encoder) { e.Uint32(m.ID); e.String(m.Handle) }

func (m *HandleReply) decode(d *Decoder) { m.ID = d.Uint32(); m.Handle = d.Handle() }

// AttrsReply is SSH_FXP_ATTRS.
type AttrsReply struct {
	Header
	Attrs Attrs
}

// Type implements [Message].
func (*AttrsReply) Type() Type { return TypeAttrs }

func (m *AttrsReply) encode(e *Encoder) { e.Uint32(m.ID); e.Attrs(&m.Attrs) }

func (m *AttrsReply) decode(d *Decoder) { m.ID = d.Uint32(); m.Attrs = d.Attrs() }

// NameEntry is one entry of a NAME reply.
type NameEntry struct {
	// Filename is the file name, or a path for REALPATH and READLINK.
	Filename string

	// Longname is the "ls -l" style line. Its format is unspecified.
	Longname string
	Attrs    Attrs
}

// minNameEntry is the smallest encoded [NameEntry]: two empty strings and an
// ATTRS with no flags.
const minNameEntry = 12

// NameReply is SSH_FXP_NAME.
type NameReply struct {
	Header
	Entries []NameEntry
}

// Type implements [Message].
func (*NameReply) Type() Type { return TypeName }

func (m *NameReply) encode(e *Encoder) {
	e.Uint32(m.ID)
	e.Uint32(uint32(len(m.Entries))) //nolint:gosec // bounded by the caller
	for i := range m.Entries {
		en := &m.Entries[i]
		e.String(en.Filename)
		e.String(en.Longname)
		e.Attrs(&en.Attrs)
	}
}

func (m *NameReply) decode(d *Decoder) {
	m.ID = d.Uint32()
	n := d.count(d.lim.MaxNames, minNameEntry, "names")
	if n == 0 {
		return
	}
	m.Entries = make([]NameEntry, 0, n)
	for range n {
		var en NameEntry
		en.Filename = d.String()
		en.Longname = d.String()
		en.Attrs = d.Attrs()
		if d.Err() != nil {
			m.Entries = nil
			return
		}
		m.Entries = append(m.Entries, en)
	}
}

// ExtendedReply is SSH_FXP_EXTENDED_REPLY. Data is extension-specific.
type ExtendedReply struct {
	Header
	Data []byte
}

// Type implements [Message].
func (*ExtendedReply) Type() Type { return TypeExtendedReply }

func (m *ExtendedReply) encode(e *Encoder) { e.Uint32(m.ID); e.Raw(m.Data) }

func (m *ExtendedReply) decode(d *Decoder) { m.ID = d.Uint32(); m.Data = d.Rest() }

// ServerLimits is the reply of the limits@openssh.com extension
// (OpenSSH PROTOCOL §4.8). A zero field means the server states no limit.
type ServerLimits struct {
	MaxPacket      uint64
	MaxRead        uint64
	MaxWrite       uint64
	MaxOpenHandles uint64
}

// AppendTo appends the encoded form, for use as [ExtendedReply.Data].
func (l ServerLimits) AppendTo(b []byte) []byte {
	e := NewEncoder(b)
	e.Uint64(l.MaxPacket)
	e.Uint64(l.MaxRead)
	e.Uint64(l.MaxWrite)
	e.Uint64(l.MaxOpenHandles)
	return e.Bytes()
}

// ParseServerLimits decodes the data of a limits@openssh.com reply.
func ParseServerLimits(data []byte) (ServerLimits, error) {
	d := NewDecoder(data, Limits{})
	l := ServerLimits{
		MaxPacket:      d.Uint64(),
		MaxRead:        d.Uint64(),
		MaxWrite:       d.Uint64(),
		MaxOpenHandles: d.Uint64(),
	}
	if err := d.Finish(); err != nil {
		return ServerLimits{}, fmt.Errorf("limits reply: %w", err)
	}
	return l, nil
}

// New returns an empty message for t, or nil if t has no message struct.
func New(t Type) Message {
	switch t {
	case TypeInit:
		return &Init{}
	case TypeVersion:
		return &VersionReply{}
	case TypeOpen:
		return &Open{}
	case TypeClose:
		return &Close{}
	case TypeRead:
		return &Read{}
	case TypeLStat, TypeStat, TypeOpenDir, TypeRealPath, TypeReadLink:
		return &PathRequest{Kind: t}
	case TypeFStat, TypeReadDir:
		return &HandleRequest{Kind: t}
	case TypeExtended:
		return &Extended{}
	case TypeStatus:
		return &StatusReply{}
	case TypeHandle:
		return &HandleReply{}
	case TypeData:
		return &Data{}
	case TypeName:
		return &NameReply{}
	case TypeAttrs:
		return &AttrsReply{}
	case TypeExtendedReply:
		return &ExtendedReply{}
	}
	return nil
}

// Unmarshal decodes a payload of type t. It rejects trailing bytes. For a
// type without a message struct it returns [ErrUnknownType].
func Unmarshal(t Type, payload []byte, lim Limits) (Message, error) {
	m := New(t)
	if m == nil {
		return nil, fmt.Errorf("%w: %v", ErrUnknownType, t)
	}
	d := NewDecoder(payload, lim)
	m.decode(d)
	if err := d.Finish(); err != nil {
		return nil, fmt.Errorf("decode %v: %w", t, err)
	}
	return m, nil
}

// PeekID returns the request ID at the start of a payload, for answering a
// packet that [Unmarshal] cannot decode.
func PeekID(payload []byte) (uint32, bool) {
	if len(payload) < 4 {
		return 0, false
	}
	return uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3]), true
}
