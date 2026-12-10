package wire

import (
	"encoding/binary"
	"fmt"
	"slices"
)

// FSCTL codes the client sends (MS-SMB2 section 2.2.31, MS-FSCC 2.3).
const (
	FsctlValidateNegotiateInfo uint32 = 0x00140204
	FsctlGetReparsePoint       uint32 = 0x000900A8
	FsctlPipeTransceive        uint32 = 0x0011C017
)

// IoctlIsFsctl is the IOCTL Flags value SMB2_0_IOCTL_IS_FSCTL.
const IoctlIsFsctl uint32 = 0x00000001

// IoctlRequest is the body of an SMB2 IOCTL request (MS-SMB2 section
// 2.2.31) with an FSCTL.
type IoctlRequest struct {
	CtlCode           uint32
	FileID            FileID
	Input             []byte
	MaxOutputResponse uint32
}

// AppendIoctlRequest appends the body of r to b; the header starts at
// b[base].
func AppendIoctlRequest(b []byte, base int, r *IoctlRequest) ([]byte, error) {
	if len(r.Input) > MaxSecurityToken {
		return nil, fmt.Errorf("smb: %d-byte IOCTL input", len(r.Input))
	}
	off := uint32(0)
	if len(r.Input) > 0 {
		off = uint32(len(b) - base + 56) //nolint:gosec // frames are small
	}
	b = binary.LittleEndian.AppendUint16(b, 57)
	b = append(b, 0, 0)
	b = binary.LittleEndian.AppendUint32(b, r.CtlCode)
	b = appendFileID(b, r.FileID)
	b = binary.LittleEndian.AppendUint32(b, off)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(r.Input))) //nolint:gosec // checked above
	b = binary.LittleEndian.AppendUint32(b, 0)                    // MaxInputResponse
	b = binary.LittleEndian.AppendUint32(b, 0)                    // OutputOffset
	b = binary.LittleEndian.AppendUint32(b, 0)                    // OutputCount
	b = binary.LittleEndian.AppendUint32(b, r.MaxOutputResponse)
	b = binary.LittleEndian.AppendUint32(b, IoctlIsFsctl)
	b = binary.LittleEndian.AppendUint32(b, 0) // Reserved2
	if len(r.Input) == 0 {
		return append(b, 0), nil
	}
	return append(b, r.Input...), nil
}

// IoctlResponse is the decoded body of an SMB2 IOCTL response (MS-SMB2
// section 2.2.32).
type IoctlResponse struct {
	CtlCode uint32
	FileID  FileID
	Output  []byte
}

// DecodeIoctlResponse decodes the IOCTL response msg (header included).
func DecodeIoctlResponse(msg []byte) (*IoctlResponse, error) {
	body, err := fixedBody(msg, 49, 48, "IOCTL response")
	if err != nil {
		return nil, err
	}
	r := &IoctlResponse{
		CtlCode: binary.LittleEndian.Uint32(body[4:]),
		FileID:  decodeFileID(body[8:]),
	}
	r.Output, err = buffer32(msg, binary.LittleEndian.Uint32(body[32:]), binary.LittleEndian.Uint32(body[36:]), HeaderSize+48, "IOCTL output")
	return r, err
}

// ValidateNegotiateInfo is the request (client values) or response
// (server values) structure of FSCTL_VALIDATE_NEGOTIATE_INFO (MS-SMB2
// sections 2.2.31.4 and 2.2.32.6). A response carries one dialect.
type ValidateNegotiateInfo struct {
	Capabilities uint32
	GUID         [16]byte
	SecurityMode uint16
	Dialects     []Dialect
}

// ValidateNegotiateResponseSize is the size of the response structure.
const ValidateNegotiateResponseSize = 24

// AppendValidateNegotiateRequest appends the request structure for v.
func AppendValidateNegotiateRequest(b []byte, v *ValidateNegotiateInfo) []byte {
	b = binary.LittleEndian.AppendUint32(b, v.Capabilities)
	b = append(b, v.GUID[:]...)
	b = binary.LittleEndian.AppendUint16(b, v.SecurityMode)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(v.Dialects))) //nolint:gosec // at most five
	for _, d := range v.Dialects {
		b = binary.LittleEndian.AppendUint16(b, uint16(d))
	}
	return b
}

// ParseValidateNegotiateResponse decodes the response structure.
func ParseValidateNegotiateResponse(b []byte) (*ValidateNegotiateInfo, error) {
	if len(b) < ValidateNegotiateResponseSize {
		return nil, fmt.Errorf("%w: VALIDATE_NEGOTIATE_INFO response of %d bytes", ErrShort, len(b))
	}
	v := &ValidateNegotiateInfo{
		Capabilities: binary.LittleEndian.Uint32(b),
		SecurityMode: binary.LittleEndian.Uint16(b[20:]),
		Dialects:     []Dialect{Dialect(binary.LittleEndian.Uint16(b[22:]))},
	}
	copy(v.GUID[:], b[4:20])
	return v, nil
}

// Equal reports whether v and o hold the same values.
func (v *ValidateNegotiateInfo) Equal(o *ValidateNegotiateInfo) bool {
	return v.Capabilities == o.Capabilities && v.GUID == o.GUID && v.SecurityMode == o.SecurityMode && slices.Equal(v.Dialects, o.Dialects)
}
