package netbios

import (
	"encoding/binary"
	"errors"
)

// Wire constants from RFC 1002 section 4.2.
const (
	nbnsPort      = 137
	typeNBSTAT    = 0x0021
	classIN       = 0x0001
	flagResponse  = 0x8000
	flagBroadcast = 0x0010
	opcodeMask    = 0x7800
	rcodeMask     = 0x000f
	headerLen     = 12
	nameEntryLen  = 18

	suffixWorkstation = 0x00
	suffixServer      = 0x20

	nameFlagGroup    = 0x8000
	nameFlagDeregist = 0x1000
	nameFlagConflict = 0x0800

	maxNames = 64 // name table entries examined
)

// nodeStatusRequest builds a NODE STATUS request for the name "*". The
// broadcast flag is set for requests sent to a broadcast address.
func nodeStatusRequest(id uint16, broadcast bool) []byte {
	b := make([]byte, headerLen, headerLen+38)
	binary.BigEndian.PutUint16(b[0:], id)
	if broadcast {
		binary.BigEndian.PutUint16(b[2:], flagBroadcast)
	}
	binary.BigEndian.PutUint16(b[4:], 1) // QDCOUNT
	// First-level encoding of "*" padded with NULs to 16 bytes: each half
	// byte becomes a letter 'A' + nibble.
	b = append(b, 32)
	name := [16]byte{'*'}
	for _, c := range name {
		b = append(b, 'A'+c>>4, 'A'+c&0x0f)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, typeNBSTAT)
	return binary.BigEndian.AppendUint16(b, classIN)
}

// nameEntry is one record of a node's name table.
type nameEntry struct {
	name   string // printable ASCII, trailing spaces removed
	suffix byte
	flags  uint16
}

func (e nameEntry) group() bool { return e.flags&nameFlagGroup != 0 }

// usable reports whether the name is in good standing.
func (e nameEntry) usable() bool { return e.flags&(nameFlagDeregist|nameFlagConflict) == 0 }

// status is a parsed NODE STATUS response.
type status struct {
	id    uint16
	names []nameEntry
}

var errStatus = errors.New("netbios: unusable node status response")

// parseNodeStatus parses a NODE STATUS response. It accepts only a response
// with opcode 0 and RCODE 0 and no question, reads the first answer's name
// table, and skips the statistics. Names that are not printable ASCII are
// dropped.
func parseNodeStatus(p []byte) (status, error) {
	var st status
	if len(p) < headerLen {
		return st, errStatus
	}
	st.id = binary.BigEndian.Uint16(p)
	flags := binary.BigEndian.Uint16(p[2:])
	if flags&flagResponse == 0 || flags&opcodeMask != 0 || flags&rcodeMask != 0 {
		return st, errStatus
	}
	if binary.BigEndian.Uint16(p[4:]) != 0 || binary.BigEndian.Uint16(p[6:]) < 1 {
		return st, errStatus
	}
	off, err := skipName(p, headerLen)
	if err != nil || len(p) < off+10 {
		return st, errStatus
	}
	if binary.BigEndian.Uint16(p[off:]) != typeNBSTAT || binary.BigEndian.Uint16(p[off+2:]) != classIN {
		return st, errStatus
	}
	rdlen := int(binary.BigEndian.Uint16(p[off+8:]))
	off += 10
	if rdlen < 1 || len(p)-off < rdlen {
		return st, errStatus
	}
	rd := p[off : off+rdlen]
	n := int(rd[0])
	if len(rd)-1 < n*nameEntryLen {
		return st, errStatus
	}
	for i := range min(n, maxNames) {
		e := rd[1+i*nameEntryLen:][:nameEntryLen]
		name, ok := printable(e[:15])
		if !ok {
			continue
		}
		st.names = append(st.names, nameEntry{name: name, suffix: e[15], flags: binary.BigEndian.Uint16(e[16:])})
	}
	return st, nil
}

// skipName returns the offset after the label-encoded name at off. Compression
// pointers are refused: a response has no question to point into.
func skipName(p []byte, off int) (int, error) {
	start := off
	for {
		if off >= len(p) {
			return 0, errStatus
		}
		l := int(p[off])
		off++
		if l == 0 {
			return off, nil
		}
		if l&0xc0 != 0 || off+l > len(p) || off+l-start > 255 {
			return 0, errStatus
		}
		off += l
	}
}

// printable trims trailing spaces and NULs and reports whether the rest is
// printable ASCII.
func printable(b []byte) (string, bool) {
	end := len(b)
	for end > 0 && (b[end-1] == ' ' || b[end-1] == 0) {
		end--
	}
	if end == 0 {
		return "", false
	}
	for _, c := range b[:end] {
		if c < 0x20 || c > 0x7e {
			return "", false
		}
	}
	return string(b[:end]), true
}

// summary is what a name table says about a host.
type summary struct {
	server string // unique <20> name, "" if none
	group  string // group <00> name, the workgroup or domain
}

// summarize finds the file server name and the workgroup.
func (st status) summarize() summary {
	var s summary
	for _, e := range st.names {
		if !e.usable() {
			continue
		}
		switch {
		case s.server == "" && !e.group() && e.suffix == suffixServer:
			s.server = e.name
		case s.group == "" && e.group() && e.suffix == suffixWorkstation:
			s.group = e.name
		}
	}
	return s
}

// isHostName accepts letters, digits, '-', '_' and '.', up to 253 bytes;
// anything else cannot go into a URL host unchanged.
func isHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}
