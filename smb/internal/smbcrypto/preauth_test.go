package smbcrypto

import (
	"crypto/sha512"
	"testing"
)

func TestPreauthHash(t *testing.T) {
	t.Parallel()
	req, resp := []byte("negotiate request"), []byte("negotiate response")

	// Compute the chain from the definition with a fresh hash per step.
	var zero [64]byte
	step1 := sha512.Sum512(append(zero[:], req...))
	want := sha512.Sum512(append(step1[:], resp...))

	var h PreauthHash
	h.Add(req)
	if [64]byte(h) != step1 {
		t.Errorf("after request: %x, want %x", h, step1)
	}
	h.Add(resp)
	if [64]byte(h) != want {
		t.Errorf("after response: %x, want %x", h, want)
	}

	// A copy taken before session setup must not change with the original.
	c := h
	h.Add([]byte("session setup"))
	if [64]byte(c) != want {
		t.Error("copy changed when the original was updated")
	}
}
