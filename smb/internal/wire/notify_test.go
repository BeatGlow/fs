package wire

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func TestChangeNotifyRequest(t *testing.T) {
	t.Parallel()
	id := FileID{Persistent: 1, Volatile: 2}
	hdr := make([]byte, HeaderSize)
	got, err := AppendChangeNotifyRequest(hdr, 0, &ChangeNotifyRequest{
		Flags: NotifyWatchTree, OutputBufferLength: 0x10000, FileID: id, CompletionFilter: 0x5B,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Concat(hdr,
		[]byte{32, 0, 1, 0}, // StructureSize, Flags
		[]byte{0, 0, 1, 0},  // OutputBufferLength
		[]byte{1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0}, // FileId
		[]byte{0x5B, 0, 0, 0}, // CompletionFilter
		[]byte{0, 0, 0, 0})    // Reserved
	if !bytes.Equal(got, want) {
		t.Errorf("request = % x\nwant      % x", got, want)
	}
	if _, err := AppendChangeNotifyRequest(hdr[:10], 0, &ChangeNotifyRequest{}); err == nil {
		t.Error("request after a short header was accepted")
	}
}

func notifyResponse(buf []byte, offset uint16) []byte {
	return slices.Concat(make([]byte, HeaderSize), u16b(9), u16b(offset), u32b(uint32(len(buf))), buf, []byte{0}) //nolint:gosec // test buffers are small
}

func TestDecodeChangeNotifyResponse(t *testing.T) {
	t.Parallel()
	buf := AppendNotifyInformation(nil, NotifyEntry{Action: NotifyActionAdded, Name: "a"})
	tests := []struct {
		name string
		msg  []byte
		want []byte
		err  error
	}{
		{"buffer", notifyResponse(buf, HeaderSize+8), buf, nil},
		{"empty", notifyResponse(nil, 0), nil, nil},
		{"offset in the fixed part", notifyResponse(buf, HeaderSize), nil, ErrMalformed},
		{"short", make([]byte, HeaderSize+4), nil, errShort},
		{"wrong size", slices.Concat(make([]byte, HeaderSize), u16b(8), make([]byte, 6)), nil, ErrMalformed},
		{"huge", notifyResponse(make([]byte, maxNotifyBuffer+1), HeaderSize+8), nil, errTooMany},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := DecodeChangeNotifyResponse(tt.msg)
			if !errors.Is(err, tt.err) || !bytes.Equal(got, tt.want) {
				t.Errorf("got % x, %v; want % x, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

// entry builds one FILE_NOTIFY_INFORMATION with explicit fields.
func notifyEntry(next uint32, action uint32, name []byte) []byte {
	return slices.Concat(u32b(next), u32b(action), u32b(uint32(len(name))), name) //nolint:gosec // test names are small
}

func TestParseNotifyInformation(t *testing.T) {
	t.Parallel()
	u := func(s string) []byte { return AppendUTF16(nil, s) }
	many := bytes.Repeat(notifyEntry(16, NotifyActionModified, u("x")[:2:2]), maxNotifyEntries)
	many = slices.Concat(many, notifyEntry(0, NotifyActionModified, u("x")))
	tests := []struct {
		name string
		buf  []byte
		want []NotifyEntry
		bad  int
		err  error
	}{
		{"empty", nil, nil, 0, nil},
		{"one", notifyEntry(0, NotifyActionAdded, u("a")), []NotifyEntry{{NotifyActionAdded, "a"}}, 0, nil},
		{"padded pair", AppendNotifyInformation(nil,
			NotifyEntry{NotifyActionRenamedOld, `d\old`}, NotifyEntry{NotifyActionRenamedNew, "ünï😀"}),
			[]NotifyEntry{{NotifyActionRenamedOld, `d\old`}, {NotifyActionRenamedNew, "ünï😀"}}, 0, nil},
		{"unknown action kept", notifyEntry(0, 99, u("a")), []NotifyEntry{{99, "a"}}, 0, nil},
		{"empty name", notifyEntry(0, NotifyActionAdded, nil), []NotifyEntry{{NotifyActionAdded, ""}}, 0, nil},
		{"unpaired surrogate skipped", slices.Concat(
			notifyEntry(16, NotifyActionAdded, []byte{0x00, 0xD8, 0, 0}), notifyEntry(0, NotifyActionAdded, u("b"))),
			[]NotifyEntry{{NotifyActionAdded, "b"}}, 1, nil},
		{"odd name length skipped", notifyEntry(0, NotifyActionAdded, []byte{'a', 0, 'b'}), nil, 1, nil},
		{"short fixed part", make([]byte, 11), nil, 0, errShort},
		{"name past the buffer", slices.Concat(u32b(0), u32b(1), u32b(100), u("a")), nil, 0, errShort},
		{"name over the limit", slices.Concat(u32b(0), u32b(1), u32b(maxPathBytes+2)), nil, 0, errTooMany},
		{"next too small", slices.Concat(notifyEntry(12, 1, u("a")), notifyEntry(0, 1, u("b"))), nil, 0, ErrMalformed},
		{"next not aligned", slices.Concat(notifyEntry(18, 1, u("a")), make([]byte, 2), notifyEntry(0, 1, u("b"))), nil, 0, ErrMalformed},
		{"next past the buffer", notifyEntry(64, 1, u("a")), nil, 0, errShort},
		{"next loops back", notifyEntry(0xFFFFFFFC, 1, u("a")), nil, 0, errShort},
		{"too many entries", many, nil, 0, errTooMany},
		{"names too long together", func() []byte {
			var b []byte
			name := make([]byte, 60<<10)
			for range 5 {
				b = append(b, notifyEntry(uint32(12+len(name)), 1, name)...) //nolint:gosec // 60 KiB
			}
			return append(b, notifyEntry(0, 1, name)...)
		}(), nil, 0, errTooMany},
		{"buffer over the limit", make([]byte, maxNotifyBuffer+1), nil, 0, errTooMany},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []NotifyEntry
			bad := 0
			err := ParseNotifyInformation(tt.buf, func(e NotifyEntry) { got = append(got, e) }, func(error) { bad++ })
			if !errors.Is(err, tt.err) {
				t.Fatalf("error %v, want %v", err, tt.err)
			}
			if err == nil && (!slices.Equal(got, tt.want) || bad != tt.bad) {
				t.Errorf("got %v with %d skipped, want %v with %d", got, bad, tt.want, tt.bad)
			}
		})
	}
}

func FuzzNotifyInformation(f *testing.F) {
	f.Add(AppendNotifyInformation(nil, NotifyEntry{NotifyActionAdded, "a.txt"}))
	f.Add(AppendNotifyInformation(nil,
		NotifyEntry{NotifyActionRenamedOld, `dir\old`}, NotifyEntry{NotifyActionRenamedNew, "new"}, NotifyEntry{NotifyActionRemoved, "ünï😀"}))
	f.Add(notifyEntry(0, 1, []byte{0x00, 0xD8}))
	f.Add(notifyEntry(8, 1, nil))
	f.Add(notifyEntry(0xFFFFFFFC, 1, []byte{'a', 0}))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, buf []byte) {
		n, total := 0, 0
		err := ParseNotifyInformation(buf, func(e NotifyEntry) {
			n++
			total += len(e.Name)
		}, nil)
		if n > len(buf)/16+1 || n > maxNotifyEntries {
			t.Fatalf("%d entries from %d bytes", n, len(buf))
		}
		// A name is at most three UTF-8 bytes per UTF-16 unit.
		if total > 3*maxNotifyNameBytes/2 {
			t.Fatalf("%d name bytes from %d bytes", total, len(buf))
		}
		if err != nil && !errors.Is(err, ErrMalformed) && !errors.Is(err, errShort) && !errors.Is(err, errTooMany) {
			t.Fatalf("unclassified error %v", err)
		}
	})
}
