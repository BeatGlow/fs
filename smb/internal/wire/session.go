package wire

import (
	"errors"
	"fmt"
)

// SessionFlags bits of the SESSION_SETUP response (MS-SMB2 section 2.2.6).
const (
	SessionFlagIsGuest     uint16 = 0x0001
	SessionFlagIsNull      uint16 = 0x0002
	SessionFlagEncryptData uint16 = 0x0004
)

// MaxSecurityToken bounds a GSS token in a SESSION_SETUP request or
// response.
const MaxSecurityToken = 64 << 10

// SessionSetupRequest is the body of an SMB2 SESSION_SETUP request
// (MS-SMB2 section 2.2.5).
type SessionSetupRequest struct {
	SecurityMode uint8
	Capabilities uint32
	Token        []byte
}

// AppendSessionSetupRequest appends r to b, whose SMB2 header starts at
// b[base] and ends at len(b).
func AppendSessionSetupRequest(b []byte, base int, r *SessionSetupRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	if len(r.Token) == 0 || len(r.Token) > MaxSecurityToken {
		return b, fmt.Errorf("session setup: %d byte token: %w", len(r.Token), ErrMalformed)
	}
	const fixed = 24
	b = le.AppendUint16(b, 25)
	b = append(b, 0, r.SecurityMode) // Flags, SecurityMode
	b = le.AppendUint32(b, r.Capabilities)
	b = le.AppendUint32(b, 0) // Channel
	b = le.AppendUint16(b, HeaderSize+fixed)
	b = le.AppendUint16(b, uint16(len(r.Token))) //nolint:gosec // checked above
	b = le.AppendUint64(b, 0)                    // PreviousSessionId
	return append(b, r.Token...), nil
}

// SessionSetupResponse is a decoded SESSION_SETUP response.
type SessionSetupResponse struct {
	SessionFlags uint16
	Token        []byte // aliases the message
}

// DecodeSessionSetupResponse decodes the SESSION_SETUP response in msg.
func DecodeSessionSetupResponse(msg []byte) (*SessionSetupResponse, error) {
	body, err := fixedBody(msg, 9, 8, "session setup response")
	if err != nil {
		return nil, err
	}
	tok, err := buffer16(msg, le.Uint16(body[4:]), le.Uint16(body[6:]), HeaderSize+8, "session setup token")
	if err != nil {
		return nil, err
	}
	return &SessionSetupResponse{SessionFlags: le.Uint16(body[2:]), Token: tok}, nil
}

// AppendEmpty4 appends the 4-byte body shared by LOGOFF, TREE_DISCONNECT
// and ECHO requests: StructureSize 4 and two reserved bytes.
func AppendEmpty4(b []byte, _ int) ([]byte, error) { return append(b, 4, 0, 0, 0), nil }

// DecodeEmpty4 checks a LOGOFF, TREE_DISCONNECT or ECHO response.
func DecodeEmpty4(msg []byte) error {
	_, err := fixedBody(msg, 4, 4, "response")
	return err
}

// Share types (MS-SMB2 section 2.2.10).
const (
	ShareTypeDisk  uint8 = 0x01
	ShareTypePipe  uint8 = 0x02
	ShareTypePrint uint8 = 0x03
)

// ShareFlags bits the client acts on (MS-SMB2 section 2.2.10).
const (
	ShareFlagDFS         uint32 = 0x00000001
	ShareFlagDFSRoot     uint32 = 0x00000002
	ShareFlagEncryptData uint32 = 0x00008000
)

// AppendTreeConnectRequest appends a TREE_CONNECT request for path, a UNC
// path such as \\server\share.
func AppendTreeConnectRequest(b []byte, base int, path string) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	name := AppendUTF16(nil, path)
	if len(name) == 0 || len(name) > 0xFFFF {
		return b, fmt.Errorf("tree connect: path of %d bytes: %w", len(name), ErrMalformed)
	}
	b = le.AppendUint16(b, 9)
	b = le.AppendUint16(b, 0) // Flags/Reserved
	b = le.AppendUint16(b, HeaderSize+8)
	b = le.AppendUint16(b, uint16(len(name))) //nolint:gosec // checked above
	return append(b, name...), nil
}

// TreeConnectResponse is a decoded TREE_CONNECT response (MS-SMB2 section
// 2.2.10).
type TreeConnectResponse struct {
	ShareType     uint8
	ShareFlags    uint32
	Capabilities  uint32
	MaximalAccess uint32
}

// DecodeTreeConnectResponse decodes the TREE_CONNECT response in msg.
func DecodeTreeConnectResponse(msg []byte) (*TreeConnectResponse, error) {
	body, err := fixedBody(msg, 16, 16, "tree connect response")
	if err != nil {
		return nil, err
	}
	return &TreeConnectResponse{
		ShareType:     body[2],
		ShareFlags:    le.Uint32(body[4:]),
		Capabilities:  le.Uint32(body[8:]),
		MaximalAccess: le.Uint32(body[12:]),
	}, nil
}

// afterHeader checks that a request body is about to be appended right
// after its header, so the fixed offsets of the body hold.
func afterHeader(b []byte, base int) error {
	if len(b) != base+HeaderSize {
		return errors.New("smb wire: request body must follow its header")
	}
	return nil
}

// fixedBody checks the StructureSize of the response body in msg and
// returns at least n bytes of it.
func fixedBody(msg []byte, size uint16, n int, what string) ([]byte, error) {
	body, err := field(msg, HeaderSize, n)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if got := le.Uint16(body); got != size {
		return nil, fmt.Errorf("%s: StructureSize %d, want %d: %w", what, got, size, ErrMalformed)
	}
	return body, nil
}

// buffer16 returns msg[off:off+n] for a buffer described by a 16-bit
// offset from the header and a length. An empty buffer may have any
// offset. A non-empty one must start at or after minOff.
func buffer16(msg []byte, off, n uint16, minOff int, what string) ([]byte, error) {
	return buffer32(msg, uint32(off), uint32(n), minOff, what)
}

func buffer32(msg []byte, off, n uint32, minOff int, what string) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	if int64(off) < int64(minOff) {
		return nil, fmt.Errorf("%s: offset %d inside the fixed part: %w", what, off, ErrMalformed)
	}
	f, err := field(msg, int(off), int(n))
	if err != nil {
		return nil, fmt.Errorf("%s: %d bytes at %d in a %d-byte message: %w", what, n, off, len(msg), err)
	}
	return f, nil
}
