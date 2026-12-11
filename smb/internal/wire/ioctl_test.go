package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestIoctlRequest(t *testing.T) {
	t.Parallel()
	v := &ValidateNegotiateInfo{Capabilities: 0x44, GUID: [16]byte{1, 2, 3}, SecurityMode: 1, Dialects: []Dialect{Dialect202, Dialect300}}
	in := AppendValidateNegotiateRequest(nil, v)
	if len(in) != 24+2*2 {
		t.Fatalf("validate negotiate input is %d bytes", len(in))
	}
	hdr := AppendHeader(nil, &Header{Command: CmdIoctl})
	b, err := AppendIoctlRequest(hdr, 0, &IoctlRequest{CtlCode: FsctlValidateNegotiateInfo, FileID: FileID{Persistent: ^uint64(0), Volatile: ^uint64(0)}, Input: in, MaxOutputResponse: ValidateNegotiateResponseSize})
	if err != nil {
		t.Fatal(err)
	}
	body := b[HeaderSize:]
	for _, c := range []struct {
		name      string
		off, want uint32
	}{
		{"CtlCode", 4, FsctlValidateNegotiateInfo},
		{"InputOffset", 24, HeaderSize + 56},
		{"InputCount", 28, 28}, // 24 + 2 dialects
		{"MaxOutputResponse", 44, ValidateNegotiateResponseSize},
		{"Flags", 48, ioctlIsFsctl},
	} {
		if got := le.Uint32(body[c.off:]); got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, got, c.want)
		}
	}
	if le.Uint16(body) != 57 || !bytes.Equal(body[56:], in) || !bytes.Equal(body[8:24], bytes.Repeat([]byte{0xff}, 16)) {
		t.Errorf("request body % x", body)
	}
	empty, err := AppendIoctlRequest(nil, 0, &IoctlRequest{CtlCode: FsctlGetReparsePoint})
	if err != nil || len(empty) != 57 || le.Uint32(empty[24:]) != 0 {
		t.Errorf("request without input: % x, %v", empty, err)
	}
	if _, err := AppendIoctlRequest(nil, 0, &IoctlRequest{Input: make([]byte, maxSecurityToken+1)}); err == nil {
		t.Error("oversized input accepted")
	}
}

func TestIoctlResponse(t *testing.T) {
	t.Parallel()
	out := []byte("0123456789abcdefghijklmnopqrstuv")[:24]
	fixed := func(off, n uint32) []byte {
		b := u16b(49)
		b = append(b, 0, 0)
		b = append(b, u32b(FsctlValidateNegotiateInfo)...)
		b = append(b, bytes.Repeat([]byte{0xff}, 16)...)
		b = append(b, u32b(0)...) // InputOffset
		b = append(b, u32b(0)...) // InputCount
		b = append(b, u32b(off)...)
		b = append(b, u32b(n)...)
		b = append(b, u32b(0)...) // Flags
		return append(b, u32b(0)...)
	}
	r, err := DecodeIoctlResponse(msgWith(fixed(HeaderSize+48, 24), out))
	if err != nil || r.CtlCode != FsctlValidateNegotiateInfo || !bytes.Equal(r.Output, out) {
		t.Fatalf("DecodeIoctlResponse = %+v, %v", r, err)
	}
	v, err := ParseValidateNegotiateResponse(r.Output)
	if err != nil || v.Capabilities != le.Uint32(out) || v.SecurityMode != le.Uint16(out[20:]) || len(v.Dialects) != 1 {
		t.Errorf("ParseValidateNegotiateResponse = %+v, %v", v, err)
	}
	for name, msg := range map[string][]byte{
		"short":            msgWith(fixed(0, 0)[:40]),
		"output past end":  msgWith(fixed(HeaderSize+48, 100), out),
		"output in header": msgWith(fixed(8, 24), out),
	} {
		if _, err := DecodeIoctlResponse(msg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ParseValidateNegotiateResponse(out[:23]); !errors.Is(err, errShort) {
		t.Errorf("short validate response: %v", err)
	}
	a := ValidateNegotiateInfo{Capabilities: 1, Dialects: []Dialect{Dialect300}}
	b := a
	if !a.Equal(&b) {
		t.Error("Equal of a copy is false")
	}
	b.Dialects = []Dialect{Dialect302}
	if a.Equal(&b) {
		t.Error("Equal ignores the dialect")
	}
}

func FuzzIoctlResponse(f *testing.F) {
	f.Add(msgWith(u16b(49), make([]byte, 46), make([]byte, 24)))
	f.Fuzz(func(t *testing.T, msg []byte) {
		r, err := DecodeIoctlResponse(msg)
		if err != nil {
			return
		}
		if len(r.Output) > len(msg) {
			t.Fatalf("output of %d bytes from a %d-byte message", len(r.Output), len(msg))
		}
		_, _ = ParseValidateNegotiateResponse(r.Output)
	})
}
