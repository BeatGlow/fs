package wire

import (
	"fmt"
	"unicode/utf16"
)

// ErrorResponse is a decoded SMB2 ERROR response (MS-SMB2 section 2.2.2).
type ErrorResponse struct {
	// Data is the ErrorData of a pre-3.1.1 response, or the data of the
	// first ERROR context with ErrorId SMB2_ERROR_ID_DEFAULT. It aliases
	// the message.
	Data []byte
}

// maxErrorContexts bounds ErrorContextCount.
const maxErrorContexts = 8

// DecodeErrorResponse decodes the ERROR response in msg. Servers send it
// for any failed request, with whatever command code the request had.
func DecodeErrorResponse(msg []byte) (*ErrorResponse, error) {
	body, err := fixedBody(msg, 9, 8, "error response")
	if err != nil {
		return nil, err
	}
	count := int(body[2])
	n := le.Uint32(body[4:])
	data, err := buffer32(msg, HeaderSize+8, n, HeaderSize+8, "error data")
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return &ErrorResponse{Data: data}, nil
	}
	if count > maxErrorContexts {
		return nil, fmt.Errorf("error response: %d contexts: %w", count, errTooMany)
	}
	// Each context starts 8-byte aligned relative to the start of the
	// ERROR response body.
	pos := 0
	for i := range count {
		pos = align8(pos)
		hdr, err := field(data, pos, 8)
		if err != nil {
			return nil, fmt.Errorf("error context %d: %w", i, err)
		}
		cd, err := field(data, pos+8, int(le.Uint32(hdr)))
		if err != nil {
			return nil, fmt.Errorf("error context %d data: %w", i, err)
		}
		if le.Uint32(hdr[4:]) == 0 { // SMB2_ERROR_ID_DEFAULT
			return &ErrorResponse{Data: cd}, nil
		}
		pos += 8 + len(cd)
	}
	return &ErrorResponse{}, nil
}

// SymlinkFlagRelative marks a relative substitute name (MS-SMB2 section
// 2.2.2.2.1).
const SymlinkFlagRelative uint32 = 0x00000001

// ReparseTagSymlink is IO_REPARSE_TAG_SYMLINK (MS-FSCC section 2.1.2.1).
const ReparseTagSymlink uint32 = 0xA000000C

const symlinkErrorTag = 0x4C4D5953

// SymlinkError is a decoded Symbolic Link Error Response.
type SymlinkError struct {
	// UnparsedPathLength is the length in bytes (UTF-16) of the part of
	// the requested path after the link.
	UnparsedPathLength int

	// Substitute is the link target, with backslash separators.
	Substitute string

	// Relative is set when Substitute is relative to the link's
	// directory.
	Relative bool
}

// ParseSymlinkError decodes the error data of a STATUS_STOPPED_ON_SYMLINK
// response.
func ParseSymlinkError(data []byte) (*SymlinkError, error) {
	hdr, err := field(data, 0, 28)
	if err != nil {
		return nil, fmt.Errorf("symlink error: %w", err)
	}
	if le.Uint32(hdr[4:]) != symlinkErrorTag || le.Uint32(hdr[8:]) != ReparseTagSymlink {
		return nil, fmt.Errorf("symlink error: tags %#x %#x: %w", le.Uint32(hdr[4:]), le.Uint32(hdr[8:]), ErrMalformed)
	}
	// SymLinkLength excludes itself and must cover what follows.
	total, err := field(data, 4, int(le.Uint32(hdr)))
	if err != nil {
		return nil, fmt.Errorf("symlink error length: %w", err)
	}
	if len(total) < 24 {
		return nil, fmt.Errorf("symlink error: SymLinkLength %d: %w", len(total), ErrMalformed)
	}
	pathBuf := total[24:]
	sub, err := field(pathBuf, int(le.Uint16(hdr[16:])), int(le.Uint16(hdr[18:])))
	if err != nil {
		return nil, fmt.Errorf("symlink substitute name: %w", err)
	}
	name, err := DecodeUTF16(sub)
	if err != nil {
		return nil, fmt.Errorf("symlink substitute name: %w", err)
	}
	return &SymlinkError{
		UnparsedPathLength: int(le.Uint16(hdr[14:])),
		Substitute:         name,
		Relative:           le.Uint32(hdr[24:])&SymlinkFlagRelative != 0,
	}, nil
}

// DecodeUTF16 decodes UTF-16LE b. Odd lengths and unpaired surrogates are
// errors, so a name that cannot round-trip is never accepted.
func DecodeUTF16(b []byte) (string, error) {
	if len(b)%2 != 0 {
		return "", fmt.Errorf("odd UTF-16 length %d: %w", len(b), ErrMalformed)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	if containsUnpaired(u) {
		return "", fmt.Errorf("unpaired UTF-16 surrogate: %w", ErrMalformed)
	}
	return string(utf16.Decode(u)), nil
}

// containsUnpaired reports whether u holds an unpaired surrogate, which
// utf16.Decode would silently turn into U+FFFD.
func containsUnpaired(u []uint16) bool {
	for i := 0; i < len(u); i++ {
		switch {
		case u[i] >= 0xD800 && u[i] < 0xDC00:
			if i+1 >= len(u) || u[i+1] < 0xDC00 || u[i+1] >= 0xE000 {
				return true
			}
			i++
		case u[i] >= 0xDC00 && u[i] < 0xE000:
			return true
		}
	}
	return false
}
