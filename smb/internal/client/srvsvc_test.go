package client

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	gofs "io/fs"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf16"

	"github.com/BeatGlow/fs/internal/dcerpc"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

func TestShareEnumRequest(t *testing.T) {
	t.Parallel()
	// MS-SRVS section 3.1.4.8 parameters in NDR order, offsets in comments.
	want := "00000000" + // 0: ServerName, NULL
		"01000000" + // 4: InfoStruct.Level (ref pointer: no referent id)
		"01000000" + // 8: union discriminant
		"01000000" + // 12: Level1 container pointer, referent 1
		"00000000" + // 16: container.EntriesRead
		"00000000" + // 20: container.Buffer, NULL
		"ffffffff" + // 24: PreferedMaximumLength
		"02000000" + // 28: ResumeHandle pointer, referent 2
		"00000000" // 32: *ResumeHandle
	if got := hex.EncodeToString(shareEnumRequest()); got != want {
		t.Errorf("request =\n%s\nwant\n%s", got, want)
	}
}

// ndr builds NDR test input by hand, independent of dcerpc.Encoder.
type ndr []byte

func (b ndr) u32(v ...uint32) ndr {
	for _, x := range v {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func (b ndr) str(s string) ndr {
	u := append(utf16.Encode([]rune(s)), 0)
	b = b.u32(uint32(len(u)), 0, uint32(len(u))) //nolint:gosec // test strings
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

// enumResponse encodes a level 1 answer: shares as (name, type, remark)
// triples, then TotalEntries, a resume handle and the return value.
func enumResponse(status uint32, shares ...Share) []byte {
	b := ndr(nil).u32(1, 1, 0x20000, uint32(len(shares))) //nolint:gosec // few
	if len(shares) == 0 {
		b = b.u32(0)
	} else {
		b = b.u32(0x20004, uint32(len(shares))) //nolint:gosec // few
		for i, s := range shares {
			b = b.u32(uint32(0x30000+2*i), s.Type, uint32(0x30001+2*i)) //nolint:gosec // few
		}
		for _, s := range shares {
			b = b.str(s.Name).str(s.Remark)
		}
	}
	return b.u32(uint32(len(shares)), 0x20008, 0, status) //nolint:gosec // few
}

func TestDecodeShareEnum(t *testing.T) {
	t.Parallel()
	two := []Share{{Name: "music", Remark: "Music library"}, {Name: "IPC$", Type: ShareTypeIPC | ShareTypeSpecial, Remark: "IPC Service"}}
	good := enumResponse(0, two...)
	tests := []struct {
		name   string
		in     []byte
		want   []Share
		status uint32
		err    string
	}{
		{name: "two shares", in: good, want: two},
		{name: "none", in: enumResponse(0), want: nil},
		{name: "more data", in: enumResponse(errorMoreData, two[0]), want: two[:1], status: errorMoreData},
		{name: "Unicode name", in: enumResponse(0, Share{Name: "Müziek 🎵"}), want: []Share{{Name: "Müziek 🎵"}}},
		{
			name: "null name and remark",
			in:   ndr(nil).u32(1, 1, 0x20000, 1, 0x20004, 1, 0, 0, 0, 1, 0, 0),
			want: []Share{{}},
		},
		{name: "null container", in: ndr(nil).u32(1, 1, 0, 0, 0, 5), want: nil, status: 5},
		{name: "no resume handle", in: ndr(nil).u32(1, 1, 0x20000, 0, 0, 0, 0, 0), want: nil},
		{name: "level 2", in: ndr(nil).u32(2, 2, 0), err: "level 2"},
		{name: "count mismatch", in: ndr(nil).u32(1, 1, 0x20000, 2, 0x20004, 3), err: "array of 3"},
		{name: "too many", in: ndr(nil).u32(1, 1, 0x20000, maxShares+1, 0x20004, maxShares+1), err: "limit"},
		{name: "count beyond the data", in: ndr(nil).u32(1, 1, 0x20000, 100, 0x20004, 100), err: "100 shares in"},
		{name: "entries without buffer", in: ndr(nil).u32(1, 1, 0x20000, 3, 0), err: "without a buffer"},
		{name: "truncated", in: good[:len(good)-6], err: "NDR"},
		{name: "truncated count", in: ndr(nil).u32(1, 1, 0x20000, 0xFFFFFFFF, 0x20004), err: "NDR"},
		{name: "trailing bytes", in: append(slices.Clone(good), 0, 0, 0, 0), err: "after the return value"},
		{name: "long name", in: enumResponse(0, Share{Name: strings.Repeat("a", maxShareName+1)}), err: "limit"},
		{name: "empty", in: nil, err: "NDR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, status, err := decodeShareEnum(tt.in)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("decodeShareEnum = %v, want error containing %q", err, tt.err)
				}
				return
			}
			if err != nil || status != tt.status || !slices.Equal(got, tt.want) {
				t.Errorf("decodeShareEnum = %+v, %#x, %v; want %+v, %#x", got, status, err, tt.want, tt.status)
			}
		})
	}
}

// FuzzShareEnumResponse checks that no server answer panics or yields more
// shares than its size allows.
func FuzzShareEnumResponse(f *testing.F) {
	f.Add(enumResponse(0, Share{Name: "music", Remark: "x"}, Share{Name: "IPC$", Type: 3}))
	f.Add(enumResponse(0))
	f.Add([]byte(ndr(nil).u32(1, 1, 0x20000, 1, 0x20004, 1, 0, 0, 0, 1, 0, 0)))
	f.Fuzz(func(t *testing.T, b []byte) {
		shares, _, err := decodeShareEnum(b)
		if err == nil && len(shares)*12 > len(b) {
			t.Fatalf("%d shares from %d bytes", len(shares), len(b))
		}
	})
}

// ipcTree connects to IPC$ of a fake server with opts.
func ipcTree(t *testing.T, opts smbtest.Options) *session.Tree {
	t.Helper()
	opts.Shares = map[string]gofs.FS{"music": fstest.MapFS{}, "share": fstest.MapFS{}}
	if opts.Credits == 0 {
		opts.Credits = 16
	}
	srv, err := smbtest.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	nc, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	conn := session.NewConn(nc, session.Config{})
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Negotiate(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, err := conn.SessionSetup(t.Context(), ntlm.NewAnonymous("TEST"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := s.TreeConnect(t.Context(), "server", "IPC$")
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// setStatus rewrites the return value at the end of the last response
// fragment.
func setStatus(status uint32) func([]byte) []byte {
	return func(p []byte) []byte {
		if p[2] == 2 && p[3]&2 != 0 {
			binary.LittleEndian.PutUint32(p[len(p)-4:], status)
		}
		return p
	}
}

func TestListShares(t *testing.T) {
	t.Parallel()
	many := make([]smbtest.ShareInfo, 200)
	for i := range many {
		many[i] = smbtest.ShareInfo{Name: strings.Repeat("s", 1+i%50) + string(rune('a'+i%26)) + string(rune('a'+i/26)), Remark: strings.Repeat("remark ", 20)}
	}
	tests := []struct {
		name   string
		opts   smbtest.Options
		n      int    // shares wanted
		status uint32 // NTSTATUS wanted in a *session.StatusError
		err    error
	}{
		{name: "default", n: 3},
		{name: "small fragments and pipe reads", opts: smbtest.Options{ShareList: many, RPCMaxFrag: 1432}, n: 200},
		{name: "enumeration refused", opts: smbtest.Options{DenyShareEnum: true}, status: 0xC0000022},
		{name: "access denied by the method", opts: smbtest.Options{MutateRPC: setStatus(errorAccessDenied)}, status: 0xC0000022},
		{name: "more data", opts: smbtest.Options{MutateRPC: setStatus(errorMoreData)}, n: 3},
		{name: "other failure", opts: smbtest.Options{MutateRPC: setStatus(0x7C)}, err: ErrShareEnum},
		{name: "bad stub", opts: smbtest.Options{MutateRPC: func(p []byte) []byte {
			if p[2] == 2 {
				p[24] = 9 // level
			}
			return p
		}}, err: session.ErrProtocol},
		{name: "bad PDU", opts: smbtest.Options{MutateRPC: func(p []byte) []byte {
			if p[2] == 2 {
				p[1] = 7
			}
			return p
		}}, err: session.ErrProtocol},
		{name: "fault", opts: smbtest.Options{MutateRPC: func(p []byte) []byte {
			if p[2] == 2 {
				p[2] = 3
			}
			return p
		}}, err: ErrShareEnum},
		{name: "bind rejected", opts: smbtest.Options{MutateRPC: func(p []byte) []byte {
			if p[2] == 12 {
				p[2] = 13
			}
			return p
		}}, err: dcerpc.ErrBindRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			shares, err := ListShares(t.Context(), ipcTree(t, tt.opts), logx.Logger{})
			var se *session.StatusError
			switch {
			case tt.status != 0:
				if !errors.As(err, &se) || uint32(se.Status) != tt.status {
					t.Fatalf("ListShares = %v, want status %#x", err, tt.status)
				}
			case tt.err != nil:
				if !errors.Is(err, tt.err) {
					t.Fatalf("ListShares = %v, want %v", err, tt.err)
				}
			case err != nil || len(shares) != tt.n:
				t.Fatalf("ListShares = %d shares, %v; want %d", len(shares), err, tt.n)
			}
		})
	}

	// The default list: the disk shares, then IPC$.
	shares, err := ListShares(t.Context(), ipcTree(t, smbtest.Options{}), logx.Logger{})
	want := []Share{{Name: "music"}, {Name: "share"}, {Name: "IPC$", Type: ShareTypeIPC | ShareTypeSpecial, Remark: "IPC Service"}}
	if err != nil || !slices.Equal(shares, want) {
		t.Errorf("ListShares = %+v, %v; want %+v", shares, err, want)
	}
}

func TestPipeData(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, pipeBuffer + 1} {
		if _, err := checkPipeData(make([]byte, n)); !errors.Is(err, session.ErrProtocol) {
			t.Errorf("checkPipeData(%d bytes) = %v", n, err)
		}
	}
}
