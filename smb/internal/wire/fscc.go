package wire

import (
	"fmt"
	"math"
	"time"
)

// FileTime is a Windows FILETIME: 100-nanosecond intervals since
// 1601-01-01 UTC (MS-DTYP section 2.3.3). Zero means "not set".
type FileTime uint64

// filetimeEpochDelta is the number of 100 ns intervals between 1601-01-01
// and 1970-01-01.
const filetimeEpochDelta = 116444736000000000

// Time converts t to UTC. Zero gives the zero time.Time. Values above
// the largest int64 are clamped to it.
func (t FileTime) Time() time.Time {
	if t == 0 {
		return time.Time{}
	}
	ticks := int64(min(t, math.MaxInt64)) - filetimeEpochDelta //nolint:gosec // clamped above
	// time.Unix normalizes a negative remainder.
	return time.Unix(ticks/10_000_000, ticks%10_000_000*100).UTC()
}

// FileTimeOf converts t to a FILETIME. The zero time gives 0.
func FileTimeOf(t time.Time) FileTime {
	if t.IsZero() {
		return 0
	}
	return FileTime(t.Unix()*10_000_000 + int64(t.Nanosecond()/100) + filetimeEpochDelta) //nolint:gosec // times after 1601
}

// File attributes (MS-FSCC section 2.6).
const (
	AttrReadonly     uint32 = 0x00000001
	AttrHidden       uint32 = 0x00000002
	AttrSystem       uint32 = 0x00000004
	AttrDirectory    uint32 = 0x00000010
	AttrArchive      uint32 = 0x00000020
	AttrNormal       uint32 = 0x00000080
	AttrReparsePoint uint32 = 0x00000400
)

// File information classes (MS-FSCC section 2.4) and file system
// information classes (section 2.5) the client queries.
const (
	ClassFileIDBothDirectoryInformation uint8 = 0x25
	ClassFileInternalInformation        uint8 = 0x06
	ClassFileNetworkOpenInformation     uint8 = 0x22
	ClassFileAttributeTagInformation    uint8 = 0x23
	ClassFileFsVolumeInformation        uint8 = 0x01
)

// Decoder limits for FSCC structures.
const (
	// MaxNameBytes bounds one file name: 255 UTF-16 code units.
	MaxNameBytes = 255 * 2

	// MaxDirectoryBuffer bounds a QUERY_DIRECTORY output buffer.
	MaxDirectoryBuffer = 1 << 20
)

// DirEntry is one FileIdBothDirectoryInformation entry (MS-FSCC section
// 2.4.22).
type DirEntry struct {
	Name string
	FileTimes

	// ReparseTag is set when Attributes has AttrReparsePoint; the EaSize
	// field carries it in that case.
	ReparseTag uint32

	// FileID is the 64-bit file id, 0 when the file system has none.
	FileID uint64
}

const dirEntryFixed = 104

// ParseDirectory decodes a buffer of FileIdBothDirectoryInformation
// entries and calls fn for each. A name that is not valid UTF-16 is
// passed to bad (which may be nil) and skipped; structural damage is an
// error.
func ParseDirectory(buf []byte, fn func(*DirEntry), bad func(err error)) error {
	if len(buf) > MaxDirectoryBuffer {
		return fmt.Errorf("directory buffer of %d bytes: %w", len(buf), ErrTooMany)
	}
	pos := 0
	for {
		fixed, err := field(buf, pos, dirEntryFixed)
		if err != nil {
			return fmt.Errorf("directory entry at %d: %w", pos, err)
		}
		next := int(le.Uint32(fixed))
		nameLen := int(le.Uint32(fixed[60:]))
		if nameLen > MaxNameBytes {
			return fmt.Errorf("directory entry name of %d bytes: %w", nameLen, ErrTooMany)
		}
		raw, err := field(buf, pos+dirEntryFixed, nameLen)
		if err != nil {
			return fmt.Errorf("directory entry name: %w", err)
		}
		if next != 0 && (next < dirEntryFixed+nameLen || next%8 != 0) {
			return fmt.Errorf("directory entry NextEntryOffset %d: %w", next, ErrMalformed)
		}
		name, err := DecodeUTF16(raw)
		switch {
		case err != nil:
			if bad != nil {
				bad(err)
			}
		default:
			e := &DirEntry{
				Name:      name,
				FileTimes: decodeFileTimes(fixed[8:]),
				FileID:    le.Uint64(fixed[96:]),
			}
			// decodeFileTimes reads the attributes at offset 48 of its
			// input; in this structure EndOfFile and AllocationSize are
			// swapped relative to FileNetworkOpenInformation.
			e.EndOfFile = int64(le.Uint64(fixed[40:]))      //nolint:gosec // signed on the wire
			e.AllocationSize = int64(le.Uint64(fixed[48:])) //nolint:gosec // signed on the wire
			e.Attributes = le.Uint32(fixed[56:])
			if e.EndOfFile < 0 {
				return fmt.Errorf("directory entry %q: negative size: %w", name, ErrMalformed)
			}
			if e.Attributes&AttrReparsePoint != 0 {
				e.ReparseTag = le.Uint32(fixed[64:])
			}
			fn(e)
		}
		if next == 0 {
			return nil
		}
		pos += next
	}
}

// ParseInternalInformation decodes FileInternalInformation: the 64-bit
// IndexNumber.
func ParseInternalInformation(b []byte) (uint64, error) {
	f, err := field(b, 0, 8)
	if err != nil {
		return 0, fmt.Errorf("FileInternalInformation: %w", err)
	}
	return le.Uint64(f), nil
}

// ParseAttributeTagInformation decodes FileAttributeTagInformation.
func ParseAttributeTagInformation(b []byte) (attrs, tag uint32, err error) {
	f, err := field(b, 0, 8)
	if err != nil {
		return 0, 0, fmt.Errorf("FileAttributeTagInformation: %w", err)
	}
	return le.Uint32(f), le.Uint32(f[4:]), nil
}

// ParseFsVolumeInformation decodes FileFsVolumeInformation and returns
// the volume serial number. The label is not needed.
func ParseFsVolumeInformation(b []byte) (serial uint32, err error) {
	f, err := field(b, 0, 18)
	if err != nil {
		return 0, fmt.Errorf("FileFsVolumeInformation: %w", err)
	}
	return le.Uint32(f[8:]), nil
}
