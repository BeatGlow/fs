package v4

import (
	"bytes"
	"strings"
	"testing"

	"github.com/beatglow/fs/nfs/internal/nfs4"
)

func dataSeg(off uint64, s string) nfs4.ReadPlusContent {
	return nfs4.ReadPlusContent{Content: nfs4.NFS4_CONTENT_DATA, Data: &nfs4.Data4{Offset: nfs4.Offset4(off), Data: []byte(s)}}
}

func holeSeg(off, n uint64) nfs4.ReadPlusContent {
	return nfs4.ReadPlusContent{Content: nfs4.NFS4_CONTENT_HOLE, Hole: &nfs4.DataInfo4{Offset: nfs4.Offset4(off), Length: nfs4.Length4(n)}}
}

func TestExpandReadPlus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		contents []nfs4.ReadPlusContent
		off      uint64
		n        uint32
		want     string
		wantErr  string
	}{
		{name: "no segments", off: 0, n: 10, want: ""},
		{name: "data only", contents: []nfs4.ReadPlusContent{dataSeg(100, "abc")}, off: 100, n: 10, want: "abc"},
		{name: "data hole data", off: 10, n: 20,
			contents: []nfs4.ReadPlusContent{dataSeg(10, "ab"), holeSeg(12, 3), dataSeg(15, "cd")},
			want:     "ab\x00\x00\x00cd"},
		{name: "hole only", contents: []nfs4.ReadPlusContent{holeSeg(0, 4)}, off: 0, n: 10, want: "\x00\x00\x00\x00"},
		{name: "hole cut at the request", contents: []nfs4.ReadPlusContent{holeSeg(5, 1<<50)}, off: 5, n: 3, want: "\x00\x00\x00"},
		{name: "zero-length segments are skipped", off: 7, n: 10,
			contents: []nfs4.ReadPlusContent{dataSeg(0, ""), holeSeg(99, 0), dataSeg(7, "x")}, want: "x"},
		{name: "data fills the request exactly", contents: []nfs4.ReadPlusContent{dataSeg(0, "abcd")}, off: 0, n: 4, want: "abcd"},
		{name: "sole data segment after empty ones", off: 4, n: 8,
			contents: []nfs4.ReadPlusContent{dataSeg(4, ""), holeSeg(4, 0), dataSeg(4, "wxyz")}, want: "wxyz"},
		{name: "data then empty data", off: 0, n: 8,
			contents: []nfs4.ReadPlusContent{dataSeg(0, "ab"), dataSeg(2, "")}, want: "ab"},
		{name: "hole then data", off: 0, n: 8,
			contents: []nfs4.ReadPlusContent{holeSeg(0, 1), dataSeg(1, "ab")}, want: "\x00ab"},
		{name: "data past the request", contents: []nfs4.ReadPlusContent{dataSeg(0, "abcde")}, off: 0, n: 4, wantErr: "beyond the 4 asked for"},
		{name: "second data past the request", contents: []nfs4.ReadPlusContent{dataSeg(0, "ab"), dataSeg(2, "cde")}, off: 0, n: 4, wantErr: "beyond"},
		{name: "gap before data", contents: []nfs4.ReadPlusContent{dataSeg(1, "a")}, off: 0, n: 4, wantErr: "at offset 1, want 0"},
		{name: "gap after hole", contents: []nfs4.ReadPlusContent{holeSeg(0, 2), dataSeg(5, "a")}, off: 0, n: 9, wantErr: "at offset 5, want 2"},
		{name: "data without body", contents: []nfs4.ReadPlusContent{{Content: nfs4.NFS4_CONTENT_DATA}}, n: 4, wantErr: "without data"},
		{name: "hole without body", contents: []nfs4.ReadPlusContent{{Content: nfs4.NFS4_CONTENT_HOLE}}, n: 4, wantErr: "without hole"},
		{name: "unknown type", contents: []nfs4.ReadPlusContent{{Content: 9}}, n: 4, wantErr: "unknown content type 9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := expandReadPlus(&nfs4.ReadPlusRes4{Contents: tt.contents}, tt.off, tt.n)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expandReadPlus error = %v, want text %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !bytes.Equal(got, []byte(tt.want)) {
				t.Errorf("expandReadPlus = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}
