package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		h    Header
	}{
		{"sync request", Header{
			CreditCharge: 1, Command: CmdRead, Credits: 32, Flags: FlagSigned,
			MessageID: 7, TreeID: 0x1234, SessionID: 0xAABBCCDD11223344,
			Signature: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		}},
		{"async response", Header{
			Status: StatusPending, Command: CmdQueryDirectory, Credits: 1,
			Flags: FlagServerToRedir | FlagAsyncCommand, MessageID: 9, AsyncID: 0x0102030405060708, SessionID: 3,
		}},
		{"compound member", Header{Command: CmdClose, Flags: FlagRelatedOperations, NextCommand: 120, MessageID: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := AppendHeader(nil, &tt.h)
			if len(b) != HeaderSize {
				t.Fatalf("AppendHeader wrote %d bytes, want %d", len(b), HeaderSize)
			}
			got, err := DecodeHeader(b)
			if err != nil {
				t.Fatalf("DecodeHeader: %v", err)
			}
			if got != tt.h {
				t.Errorf("DecodeHeader(AppendHeader(h)) = %+v, want %+v", got, tt.h)
			}
		})
	}
}

// TestHeaderLayout checks field offsets against MS-SMB2 section 2.2.1 with
// hand-placed bytes.
func TestHeaderLayout(t *testing.T) {
	t.Parallel()
	b := AppendHeader(nil, &Header{
		CreditCharge: 0x0102, Status: 0xC0000022, Command: CmdCreate, Credits: 0x0304,
		Flags: 0x05060708, NextCommand: 0x090A0B0C, MessageID: 0x1112131415161718,
		TreeID: 0x21222324, SessionID: 0x3132333435363738,
	})
	want := []byte{
		0xFE, 'S', 'M', 'B', 64, 0, 0x02, 0x01,
		0x22, 0x00, 0x00, 0xC0, 0x05, 0x00, 0x04, 0x03,
		0x08, 0x07, 0x06, 0x05, 0x0C, 0x0B, 0x0A, 0x09,
		0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
		0, 0, 0, 0, 0x24, 0x23, 0x22, 0x21,
		0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31,
	}
	if !bytes.Equal(b[:48], want) {
		t.Errorf("header bytes:\n got % x\nwant % x", b[:48], want)
	}
}

func TestDecodeHeaderErrors(t *testing.T) {
	t.Parallel()
	good := AppendHeader(nil, &Header{Command: CmdNegotiate})
	mod := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	tests := []struct {
		name string
		msg  []byte
		want error
	}{
		{"empty", nil, ErrShort},
		{"63 bytes", good[:63], ErrShort},
		{"SMB1 protocol id", mod(func(b []byte) { b[0] = 0xFF }), ErrMalformed},
		{"transform header", mod(func(b []byte) { b[0] = 0xFD }), ErrMalformed},
		{"StructureSize 65", mod(func(b []byte) { b[4] = 65 }), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := DecodeHeader(tt.msg); !errors.Is(err, tt.want) {
				t.Errorf("DecodeHeader error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestStrings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		got, want string
	}{
		{CmdQueryDirectory.String(), "QUERY_DIRECTORY"},
		{CmdServerToClient.String(), "SERVER_TO_CLIENT_NOTIFICATION"},
		{Command(0x99).String(), "Command(0x0099)"},
		{StatusAccessDenied.String(), "STATUS_ACCESS_DENIED"},
		{Status(0xC0001234).String(), "NTSTATUS(0xC0001234)"},
		{Dialect311.String(), "3.1.1"},
		{Dialect(0x0400).String(), "Dialect(0x0400)"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("String() = %q, want %q", tt.got, tt.want)
		}
	}
	if !StatusLogonFailure.IsError() || StatusPending.IsError() || StatusSuccess.IsError() {
		t.Error("IsError gives the wrong severity")
	}
}

func FuzzHeader(f *testing.F) {
	f.Add(AppendHeader(nil, &Header{Command: CmdNegotiate}))
	f.Add(AppendHeader(nil, &Header{Flags: FlagAsyncCommand | FlagServerToRedir, AsyncID: 5}))
	f.Add([]byte{0xFE, 'S', 'M', 'B'})
	f.Fuzz(func(t *testing.T, msg []byte) {
		h, err := DecodeHeader(msg)
		if err != nil {
			return
		}
		// Reserved bytes in the sync form are not kept, so compare the
		// re-decoded header, not the bytes.
		again, err := DecodeHeader(AppendHeader(nil, &h))
		if err != nil || again != h {
			t.Fatalf("round trip: %+v, %v; want %+v", again, err, h)
		}
	})
}
