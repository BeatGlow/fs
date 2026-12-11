package smbtest

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestPipeServer(t *testing.T) {
	t.Parallel()
	s, dial, err := NewPipeServer(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Addr() == "" {
		t.Error("Addr is empty")
	}
	c, err := dial(t.Context(), "tcp", s.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close hangs up the connections it accepted.
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Read after Close = %v, want EOF or a closed pipe", err)
	}
	if _, err := dial(t.Context(), "tcp", s.Addr()); err == nil {
		t.Error("dial after Close succeeded")
	}
}

func TestPipeDialCancelled(t *testing.T) {
	t.Parallel()
	s, dial, err := NewPipeServer(Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The server's accept loop is gone, so nobody takes the connection.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dial(ctx, "tcp", s.Addr()); err == nil {
		t.Error("dial with a cancelled context succeeded")
	}
}
