package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// pattern returns n bytes that differ at every 64 KiB boundary, so a
// chunk placed at the wrong offset is caught.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/65536)
	}
	return b
}

func TestReadAtPipelined(t *testing.T) {
	t.Parallel()
	data := pattern(1<<20 + 12345)
	tree := fstest.MapFS{"f": {Data: data}}
	tests := []struct {
		name    string
		opts    smbtest.Options
		cfg     Config
		off     int
		n       int
		wantN   int
		wantEOF bool
		reads   int // READ requests expected, 0 to skip the check
	}{
		{name: "whole file in 64 KiB chunks", cfg: Config{ReadSize: 64 << 10}, n: len(data), wantN: len(data), reads: 17},
		{name: "one READ when it fits", cfg: Config{ReadSize: 1 << 20}, n: 1 << 20, wantN: 1 << 20, reads: 1},
		{name: "server MaxReadSize caps the chunk", cfg: Config{ReadSize: 4 << 20}, n: len(data), wantN: len(data), reads: 2},
		{name: "past the end", cfg: Config{ReadSize: 64 << 10}, off: 1 << 20, n: 256 << 10, wantN: 12345, wantEOF: true},
		{name: "starting past the end", cfg: Config{ReadSize: 64 << 10}, off: 2 << 20, n: 200 << 10, wantN: 0, wantEOF: true},
		{name: "pipeline of one", cfg: Config{ReadSize: 64 << 10, Pipeline: 1}, off: 3, n: 300 << 10, wantN: 300 << 10},
		{
			name: "too few credits falls back to 64 KiB",
			opts: smbtest.Options{Credits: 2, MaxCredits: 6}, cfg: Config{ReadSize: 1 << 20},
			n: 512 << 10, wantN: 512 << 10, reads: 8,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, srv := newClient(t, tt.opts, tree, tt.cfg)
			if !c.tree.Session().Conn().MultiCredit() && tt.cfg.ReadSize > 64<<10 {
				t.Skip("fake server without multi-credit")
			}
			h, err := c.Open(t.Context(), ".", "f")
			if err != nil {
				t.Fatal(err)
			}
			before := countReads(srv)
			p := make([]byte, tt.n)
			n, err := c.ReadAt(t.Context(), h, p, int64(tt.off))
			if n != tt.wantN || errors.Is(err, io.EOF) != tt.wantEOF || (err != nil && !errors.Is(err, io.EOF)) {
				t.Fatalf("ReadAt = %d, %v; want %d, EOF %v", n, err, tt.wantN, tt.wantEOF)
			}
			if n > 0 && !bytes.Equal(p[:n], data[tt.off:tt.off+n]) {
				t.Error("data differs")
			}
			if got := countReads(srv) - before; tt.reads > 0 && got != tt.reads {
				t.Errorf("%d READ requests, want %d", got, tt.reads)
			}
		})
	}
}

func countReads(srv *smbtest.Server) int {
	n := 0
	for _, r := range srv.Requests() {
		if r.Command == uint16(wire.CmdRead) {
			n++
		}
	}
	return n
}

func TestReadAtFailure(t *testing.T) {
	t.Parallel()
	data := pattern(1 << 20)
	const failAt = 256 << 10
	const accessDenied = 0xC0000022
	failReads := func(r smbtest.Request) uint32 {
		// READ body: StructureSize, Padding, Flags, Length, Offset.
		if r.Command == smbtest.CommandRead && len(r.Raw) >= 64+16 &&
			binary.LittleEndian.Uint64(r.Raw[64+8:]) >= failAt {
			return accessDenied
		}
		return 0
	}
	c, _ := newClient(t, smbtest.Options{Fail: failReads}, fstest.MapFS{"f": {Data: data}}, Config{ReadSize: 64 << 10, Pipeline: 4})
	h, err := c.Open(t.Context(), ".", "f")
	if err != nil {
		t.Fatal(err)
	}
	p := make([]byte, len(data))
	n, err := c.ReadAt(t.Context(), h, p, 0)
	var se *session.StatusError
	if n != failAt || !errors.As(err, &se) || se.Status != accessDenied {
		t.Fatalf("ReadAt = %d, %v; want %d and ACCESS_DENIED", n, err, failAt)
	}
	if !bytes.Equal(p[:n], data[:n]) {
		t.Error("data before the failure differs")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.ReadAt(ctx, h, p, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadAt with a cancelled context = %v", err)
	}
	if _, err := c.ReadAt(t.Context(), h, p, -1); err == nil {
		t.Error("negative offset accepted")
	}
	if n, err := c.ReadAt(t.Context(), h, nil, 0); n != 0 || err != nil {
		t.Errorf("empty ReadAt = %d, %v", n, err)
	}
}
