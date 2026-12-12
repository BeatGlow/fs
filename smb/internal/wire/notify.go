package wire

import (
	"fmt"
)

// CHANGE_NOTIFY request flags (MS-SMB2 section 2.2.35).
const (
	// NotifyWatchTree asks for changes in the whole subtree, not only in
	// the directory itself.
	NotifyWatchTree uint16 = 0x0001
)

// CompletionFilter bits of a CHANGE_NOTIFY request (MS-SMB2 section
// 2.2.35).
const (
	NotifyChangeFileName  uint32 = 0x00000001
	NotifyChangeDirName   uint32 = 0x00000002
	NotifyChangeSize      uint32 = 0x00000008
	NotifyChangeLastWrite uint32 = 0x00000010
	NotifyChangeCreation  uint32 = 0x00000040
)

// FILE_NOTIFY_INFORMATION actions (MS-FSCC section 2.7.1).
const (
	NotifyActionAdded      uint32 = 0x00000001
	NotifyActionRemoved    uint32 = 0x00000002
	NotifyActionModified   uint32 = 0x00000003
	NotifyActionRenamedOld uint32 = 0x00000004
	NotifyActionRenamedNew uint32 = 0x00000005
)

// Decoder limits for FILE_NOTIFY_INFORMATION buffers.
const (
	// maxNotifyBuffer bounds a CHANGE_NOTIFY output buffer.
	maxNotifyBuffer = 1 << 20

	// maxNotifyEntries bounds the entries of one buffer. A 64 KiB buffer
	// holds at most 4096 of the smallest, 16 bytes each.
	maxNotifyEntries = 8192

	// maxNotifyNameBytes bounds the names of one buffer together, in
	// UTF-16 bytes.
	maxNotifyNameBytes = 256 << 10

	// notifyEntryFixed is the size of NextEntryOffset, Action and
	// FileNameLength.
	notifyEntryFixed = 12
)

// ChangeNotifyRequest is the body of an SMB2 CHANGE_NOTIFY request
// (MS-SMB2 section 2.2.35).
type ChangeNotifyRequest struct {
	Flags              uint16
	OutputBufferLength uint32
	FileID             FileID
	CompletionFilter   uint32
}

// AppendChangeNotifyRequest appends r to b, whose SMB2 header starts at
// b[base].
func AppendChangeNotifyRequest(b []byte, base int, r *ChangeNotifyRequest) ([]byte, error) {
	if err := afterHeader(b, base); err != nil {
		return b, err
	}
	b = le.AppendUint16(b, 32)
	b = le.AppendUint16(b, r.Flags)
	b = le.AppendUint32(b, r.OutputBufferLength)
	b = appendFileID(b, r.FileID)
	b = le.AppendUint32(b, r.CompletionFilter)
	return le.AppendUint32(b, 0), nil // Reserved
}

// DecodeChangeNotifyResponse returns the output buffer of the CHANGE_NOTIFY
// response in msg. It aliases msg. The buffer is empty for a response
// without changes.
func DecodeChangeNotifyResponse(msg []byte) ([]byte, error) {
	buf, err := decodeOutputBuffer(msg, "change notify response")
	if err != nil {
		return nil, err
	}
	if len(buf) > maxNotifyBuffer {
		return nil, fmt.Errorf("change notify buffer of %d bytes: %w", len(buf), errTooMany)
	}
	return buf, nil
}

// NotifyEntry is one FILE_NOTIFY_INFORMATION entry (MS-FSCC section
// 2.7.1).
type NotifyEntry struct {
	// Action is one of the NotifyAction values, or another value the
	// server sent.
	Action uint32

	// Name is the file name relative to the watched directory, with
	// backslash separators as the server sent it. It is not checked.
	Name string
}

// ParseNotifyInformation decodes a buffer of FILE_NOTIFY_INFORMATION
// entries and calls fn for each. A name that is not valid UTF-16 is passed
// to bad (which may be nil) and skipped; structural damage is an error. An
// empty buffer holds no entries.
func ParseNotifyInformation(buf []byte, fn func(NotifyEntry), bad func(err error)) error {
	if len(buf) > maxNotifyBuffer {
		return fmt.Errorf("notify buffer of %d bytes: %w", len(buf), errTooMany)
	}
	if len(buf) == 0 {
		return nil
	}
	pos, total := 0, 0
	for n := 1; ; n++ {
		if n > maxNotifyEntries {
			return fmt.Errorf("more than %d notify entries: %w", maxNotifyEntries, errTooMany)
		}
		fixed, err := field(buf, pos, notifyEntryFixed)
		if err != nil {
			return fmt.Errorf("notify entry at %d: %w", pos, err)
		}
		next := u32Int(fixed)
		nameLen := u32Int(fixed[8:])
		if nameLen > maxPathBytes {
			return fmt.Errorf("notify entry name of %d bytes: %w", nameLen, errTooMany)
		}
		if total += nameLen; total > maxNotifyNameBytes {
			return fmt.Errorf("notify entry names of %d bytes: %w", total, errTooMany)
		}
		raw, err := field(buf, pos+notifyEntryFixed, nameLen)
		if err != nil {
			return fmt.Errorf("notify entry name: %w", err)
		}
		if next != 0 && (next < notifyEntryFixed+nameLen || next%4 != 0) {
			return fmt.Errorf("notify entry NextEntryOffset %d: %w", next, ErrMalformed)
		}
		if name, err := DecodeUTF16(raw); err != nil {
			if bad != nil {
				bad(err)
			}
		} else {
			fn(NotifyEntry{Action: le.Uint32(fixed[4:]), Name: name})
		}
		if next == 0 {
			return nil
		}
		pos += next
	}
}

// AppendNotifyInformation appends entries as FILE_NOTIFY_INFORMATION, each
// aligned to 4 bytes. It is for tests and servers.
func AppendNotifyInformation(b []byte, entries ...NotifyEntry) []byte {
	for i, e := range entries {
		name := AppendUTF16(nil, e.Name)
		size := notifyEntryFixed + len(name)
		pad := (4 - size%4) % 4
		next := uint32(0)
		if i < len(entries)-1 {
			next = uint32(size + pad) //nolint:gosec // names are bounded by the caller
		}
		b = le.AppendUint32(b, next)
		b = le.AppendUint32(b, e.Action)
		b = le.AppendUint32(b, uint32(len(name))) //nolint:gosec // names are bounded by the caller
		b = append(b, name...)
		if i < len(entries)-1 {
			b = append(b, make([]byte, pad)...)
		}
	}
	return b
}
