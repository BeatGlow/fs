package ctrl

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// loopReader returns b over and over, so a bufio.Reader on it never runs
// dry.
type loopReader struct {
	b   []byte
	off int
}

func (r *loopReader) Read(p []byte) (int, error) {
	n := copy(p, r.b[r.off:])
	r.off = (r.off + n) % len(r.b)
	return n, nil
}

// featReply is a 40-line FEAT reply, about the size vsftpd and pure-ftpd
// send.
func featReply() string {
	var sb strings.Builder
	sb.WriteString("211-Features:\r\n")
	for i := range 38 {
		sb.WriteString(" FEATURE")
		sb.WriteByte(byte('A' + i%26))
		sb.WriteString(" some parameters;here\r\n")
	}
	sb.WriteString("211 End\r\n")
	return sb.String()
}

func BenchmarkReadReply(b *testing.B) {
	tests := []struct {
		name  string
		reply string
		lines int
	}{
		{name: "single", reply: "200 Command okay.\r\n", lines: 1},
		{name: "feat40", reply: featReply(), lines: 40},
	}
	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			br := bufio.NewReaderSize(&loopReader{b: []byte(tt.reply)}, MaxLineLength)
			b.SetBytes(int64(len(tt.reply)))
			b.ReportAllocs()
			for b.Loop() {
				r, err := ReadReply(br, 0)
				if err != nil || len(r.Lines) != tt.lines {
					b.Fatalf("ReadReply = %d lines, %v", len(r.Lines), err)
				}
			}
		})
	}
}

// echoServer answers every command line on c with "200 OK".
func echoServer(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	for {
		if _, err := br.ReadSlice('\n'); err != nil {
			return
		}
		if _, err := io.WriteString(c, "200 OK\r\n"); err != nil {
			return
		}
	}
}

// benchConn returns a Conn whose peer is echoServer, over net.Pipe or
// loopback TCP.
func benchConn(b *testing.B, network string) *Conn {
	b.Helper()
	var client, server net.Conn
	switch network {
	case "pipe":
		client, server = net.Pipe()
	case "tcp":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			accepted <- c
		}()
		client, err = net.Dial("tcp", ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		server = <-accepted
		if server == nil {
			b.Fatal("accept failed")
		}
	}
	done := make(chan struct{})
	go func() { echoServer(server); close(done) }()
	b.Cleanup(func() { _ = client.Close(); <-done })
	return &Conn{
		cfg: Config{CallTimeout: time.Minute},
		raw: client,
		nc:  client,
		br:  bufio.NewReaderSize(client, MaxLineLength),
	}
}

func BenchmarkCmd(b *testing.B) {
	for _, network := range []string{"pipe", "tcp"} {
		b.Run(network, func(b *testing.B) {
			c := benchConn(b, network)
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				r, err := c.Cmd(ctx, "SIZE", "/music/some album/01 - a track.flac")
				if err != nil || r.Code != 200 {
					b.Fatalf("Cmd = %v, %v", r, err)
				}
			}
		})
	}
}

func BenchmarkCmdDeadline(b *testing.B) {
	c := benchConn(b, "tcp")
	ctx, cancel := context.WithTimeout(b.Context(), time.Hour)
	defer cancel()
	b.ReportAllocs()
	for b.Loop() {
		r, err := c.Cmd(ctx, "NOOP")
		if err != nil || r.Code != 200 {
			b.Fatalf("Cmd = %v, %v", r, err)
		}
	}
}
