package nfs3

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

var verf = [NFS3_COOKIEVERFSIZE]byte{1, 2, 3, 4, 5, 6, 7, 8}

func entries(n int, plus bool) []DirEntry {
	var es []DirEntry
	if n > 0 {
		es = make([]DirEntry, n)
	}
	for i := range es {
		es[i] = DirEntry{FileID: uint64(100 + i), Name: fmt.Sprintf("file%03d", i), Cookie: uint64(i + 1)}
		if plus {
			es[i].Attr = sampleAttr(uint64(100 + i))
			es[i].Handle = []byte{byte(i), 1}
		}
	}
	return es
}

// encodedSize returns the length of the results after the status word and
// the directory attributes, the part that a count bounds.
func encodedSize(t *testing.T, m xdr.Marshaler, dirAttr bool) uint32 {
	t.Helper()
	n := len(marshal(t, m)) - 4 - 4
	if dirAttr {
		n -= 84
	}
	return uint32(n) //nolint:gosec // the result is a few hundred bytes
}

func TestReaddir(t *testing.T) {
	t.Parallel()
	const count = 4096
	page := func(n int, eof bool) *DirPage {
		return &DirPage{DirAttr: sampleAttr(1), Verf: verf, Entries: entries(n, false), EOF: eof}
	}
	tests := []struct {
		name    string
		count   uint32
		reply   xdr.Marshaler
		want    *DirPage
		status  Nfsstat3
		wantErr error
	}{
		{name: "empty directory", count: count, reply: page(0, true).ReaddirRes(), want: page(0, true)},
		{name: "entries", count: count, reply: page(5, false).ReaddirRes(), want: page(5, false)},
		{name: "no attributes", count: count, reply: (&DirPage{Entries: entries(2, false)}).ReaddirRes(), want: &DirPage{Entries: entries(2, false)}},
		{
			name:  "exactly count bytes",
			count: encodedSize(t, page(5, true).ReaddirRes(), true),
			reply: page(5, true).ReaddirRes(), want: page(5, true),
		},
		{
			name:  "over count within the slack",
			count: encodedSize(t, page(5, true).ReaddirRes(), true) - 1,
			reply: page(5, true).ReaddirRes(), want: page(5, true),
		},
		{name: "zero count, small page", count: 0, reply: page(1, false).ReaddirRes(), want: page(1, false)},
		{name: "past the slack", count: 0, reply: page(400, false).ReaddirRes(), wantErr: ErrBadReply},
		{
			name: "name too long", count: 1 << 20,
			reply:   &READDIR3res{Resok: &READDIR3resok{Reply: Dirlist3{Entries: &Entry3{Name: Filename3(strings.Repeat("n", MaxNameLen+1))}}}},
			wantErr: xdr.ErrTooLarge,
		},
		{
			name: "longest name", count: 1 << 20,
			reply: &READDIR3res{Resok: &READDIR3resok{Reply: Dirlist3{Entries: &Entry3{Name: Filename3(strings.Repeat("n", MaxNameLen))}}}},
			want:  &DirPage{Entries: []DirEntry{{Name: strings.Repeat("n", MaxNameLen)}}},
		},
		{name: "stale cookie", count: count, reply: &READDIR3res{Status: NFS3ERR_BAD_COOKIE, Resfail: &READDIR3resfail{Attributes: PostAttr(sampleAttr(1))}}, status: NFS3ERR_BAD_COOKIE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := nfsServer(t, map[uint32]handler{NFSPROC3_READDIR: func(b []byte) xdr.Marshaler {
				a := args[READDIR3args](t, b)
				if !bytes.Equal(a.Dir.Data, fh) || a.Cookie != 42 || a.Cookieverf != verf || uint32(a.Count) != tt.count {
					t.Errorf("args = %+v", a)
				}
				return tt.reply
			}})
			got, err := Readdir(t.Context(), c, fh, 42, verf, tt.count)
			checkPage(t, got, err, tt.want, tt.status, tt.wantErr, "READDIR")
		})
	}
}

func checkPage(t *testing.T, got *DirPage, err error, want *DirPage, st Nfsstat3, wantErr error, op string) {
	t.Helper()
	switch {
	case wantErr != nil:
		if !errors.Is(err, wantErr) {
			t.Errorf("error = %v, want %v", err, wantErr)
		}
	case st != NFS3_OK:
		statusError(t, err, op, st)
	case err != nil:
		t.Errorf("error = %v", err)
	case !reflect.DeepEqual(got, want):
		t.Errorf("page = %+v\nwant   %+v", got, want)
	}
}

func TestReaddirplus(t *testing.T) {
	t.Parallel()
	const count = 1 << 16
	page := func(n int, eof bool) *DirPage {
		return &DirPage{DirAttr: sampleAttr(1), Verf: verf, Entries: entries(n, true), EOF: eof}
	}
	mixed := &DirPage{Entries: []DirEntry{
		{FileID: 1, Name: "full", Cookie: 1, Attr: sampleAttr(1), Handle: []byte{1}},
		{FileID: 2, Name: "bare", Cookie: 2},
		{FileID: 3, Name: "attr only", Cookie: 3, Attr: sampleAttr(3)},
	}, EOF: true}
	emptyHandle := &DirPage{Entries: []DirEntry{{Name: "x", Handle: []byte{}}}}
	tests := []struct {
		name     string
		maxcount uint32
		reply    xdr.Marshaler
		want     *DirPage
		status   Nfsstat3
		wantErr  error
	}{
		{name: "entries", maxcount: count, reply: page(6, true).ReaddirplusRes(), want: page(6, true)},
		{name: "mixed", maxcount: count, reply: mixed.ReaddirplusRes(), want: mixed},
		{name: "empty", maxcount: count, reply: page(0, true).ReaddirplusRes(), want: page(0, true)},
		{
			name:     "exactly maxcount bytes",
			maxcount: encodedSize(t, page(6, true).ReaddirplusRes(), true),
			reply:    page(6, true).ReaddirplusRes(), want: page(6, true),
		},
		{
			name:     "over maxcount within the slack",
			maxcount: encodedSize(t, page(6, true).ReaddirplusRes(), true) - 1,
			reply:    page(6, true).ReaddirplusRes(), want: page(6, true),
		},
		{name: "past the slack", maxcount: 0, reply: page(100, false).ReaddirplusRes(), wantErr: ErrBadReply},
		{name: "empty handle", maxcount: count, reply: emptyHandle.ReaddirplusRes(), wantErr: ErrBadReply},
		{
			name: "name too long", maxcount: 1 << 20,
			reply:   &READDIRPLUS3res{Resok: &READDIRPLUS3resok{Reply: Dirlistplus3{Entries: &Entryplus3{Name: Filename3(strings.Repeat("n", 256))}}}},
			wantErr: xdr.ErrTooLarge,
		},
		{name: "not a directory", maxcount: count, reply: &READDIRPLUS3res{Status: NFS3ERR_NOTDIR, Resfail: &READDIRPLUS3resfail{}}, status: NFS3ERR_NOTDIR},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := nfsServer(t, map[uint32]handler{NFSPROC3_READDIRPLUS: func(b []byte) xdr.Marshaler {
				a := args[READDIRPLUS3args](t, b)
				if !bytes.Equal(a.Dir.Data, fh) || a.Cookie != 7 || a.Dircount != 1000 || uint32(a.Maxcount) != tt.maxcount {
					t.Errorf("args = %+v", a)
				}
				return tt.reply
			}})
			got, err := Readdirplus(t.Context(), c, fh, 7, [8]byte{}, 1000, tt.maxcount)
			checkPage(t, got, err, tt.want, tt.status, tt.wantErr, "READDIRPLUS")
		})
	}
}

// TestDirEntryCap sends more entries than MaxDirEntries in a reply that a
// huge count would otherwise allow.
func TestDirEntryCap(t *testing.T) {
	t.Parallel()
	for _, plus := range []bool{false, true} {
		t.Run(fmt.Sprint("plus=", plus), func(t *testing.T) {
			t.Parallel()
			var e xdr.Encoder
			e.Uint32(uint32(NFS3_OK))
			e.Bool(false)                  // dir_attributes
			e.FixedOpaque(make([]byte, 8)) // cookieverf
			for range MaxDirEntries + 1 {
				e.Bool(true)
				e.Uint64(1)
				e.Uint32(0) // empty name
				e.Uint64(1)
				if plus {
					e.Bool(false)
					e.Bool(false)
				}
			}
			e.Bool(false)
			e.Bool(true)
			r := dirReply{plus: plus, limit: 1 << 31}
			err := r.UnmarshalXDR(xdr.NewDecoder(e.Bytes(), xdr.Limits{}))
			if !errors.Is(err, ErrBadReply) {
				t.Errorf("error = %v, want ErrBadReply", err)
			}
			if len(r.page.Entries) != MaxDirEntries {
				t.Errorf("decoded %d entries, want %d", len(r.page.Entries), MaxDirEntries)
			}
		})
	}
}

// TestDirReplyTruncated cuts valid replies short at every word: each prefix
// fails.
func TestDirReplyTruncated(t *testing.T) {
	t.Parallel()
	for _, plus := range []bool{false, true} {
		t.Run(fmt.Sprint("plus=", plus), func(t *testing.T) {
			t.Parallel()
			p := &DirPage{DirAttr: sampleAttr(1), Verf: verf, Entries: entries(3, plus), EOF: true}
			var wire []byte
			if plus {
				wire = marshal(t, p.ReaddirplusRes())
			} else {
				wire = marshal(t, p.ReaddirRes())
			}
			for n := 0; n < len(wire); n += 4 {
				r := dirReply{plus: plus, limit: 1 << 20}
				if err := r.UnmarshalXDR(xdr.NewDecoder(wire[:n], xdr.Limits{})); err == nil {
					t.Errorf("prefix of %d of %d bytes decoded", n, len(wire))
				}
			}
			r := dirReply{plus: plus, limit: 1 << 20}
			if err := r.UnmarshalXDR(xdr.NewDecoder(wire, xdr.Limits{})); err != nil || !reflect.DeepEqual(&r.page, p) {
				t.Errorf("whole reply: %v, %+v", err, r.page)
			}
		})
	}
}
