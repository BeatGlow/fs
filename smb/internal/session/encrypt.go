package session

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// ErrEncryptionUnavailable means Config.Encryption is [EncryptOn] but the
// session cannot be encrypted: a 2.x dialect, no shared cipher, or a guest
// or anonymous session, which has no key.
var ErrEncryptionUnavailable = errors.New("smb session: encryption required but not available")

// sessionCrypto is the encryption state of one session (MS-SMB2 section
// 3.2.4.1.8): its keys, and whether all requests or only those for some
// trees are encrypted.
type sessionCrypto struct {
	c     *smbcrypto.Crypter
	all   bool            // Session.EncryptData, or Config.Encryption is not EncryptOff
	trees map[uint32]bool // TreeConnect.EncryptData; guarded by Conn.mu
}

// setCrypto registers the keys of session id.
func (c *Conn) setCrypto(id uint64, cr *smbcrypto.Crypter, all bool) {
	c.mu.Lock()
	c.crypts[id] = &sessionCrypto{c: cr, all: all, trees: map[uint32]bool{}}
	c.mu.Unlock()
}

// encryptTree marks tree tid of session id as encrypted. It fails if the
// session has no keys.
func (c *Conn) encryptTree(id uint64, tid uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc := c.crypts[id]
	if sc == nil {
		return ErrEncryptionRequired
	}
	sc.trees[tid] = true
	return nil
}

// dropCrypto forgets the keys of session id once it is gone.
func (c *Conn) dropCrypto(id uint64) {
	c.mu.Lock()
	delete(c.crypts, id)
	c.mu.Unlock()
}

// crypterFor returns the Crypter that must encrypt a frame of reqs, or nil
// to send it in the clear. Callers hold c.mu.
func (c *Conn) crypterFor(reqs []*Request) (*smbcrypto.Crypter, error) {
	sc := c.crypts[reqs[0].SessionID]
	if sc == nil {
		return nil, nil
	}
	enc := false
	for _, r := range reqs {
		if r.SessionID != reqs[0].SessionID {
			// Section 3.2.4.1.4: a compound sent encrypted belongs to one
			// session; this client never mixes them.
			return nil, errors.New("smb session: compound spans sessions")
		}
		enc = enc || sc.all || sc.trees[r.TreeID]
	}
	if !enc {
		return nil, nil
	}
	return sc.c, nil
}

// decrypt opens an encrypted frame (section 3.2.5.1.1.1) and checks that
// every message in it belongs to the session that encrypted it. Every
// failure ends the connection.
func (c *Conn) decrypt(frame []byte) ([]byte, error) {
	h, err := wire.DecodeTransformHeader(frame)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	c.mu.Lock()
	sc := c.crypts[h.SessionID]
	c.mu.Unlock()
	if sc == nil {
		return nil, fmt.Errorf("%w: encrypted message for unknown session %#x", ErrProtocol, h.SessionID)
	}
	plain, err := sc.c.Open(frame)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	if len(plain) >= 4 && !bytes.Equal(plain[:4], wire.ProtocolSMB2) {
		// Nested transform or compression: neither is allowed here.
		return nil, fmt.Errorf("%w: encrypted message holds protocol id % x", ErrProtocol, plain[:4])
	}
	for rest := plain; len(rest) > 0; {
		hd, err := wire.DecodeHeader(rest)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		if hd.SessionID != h.SessionID {
			return nil, fmt.Errorf("%w: encrypted response for session %#x in a frame for %#x", ErrProtocol, hd.SessionID, h.SessionID)
		}
		if hd.NextCommand == 0 {
			break
		}
		// Compare as uint64: int(NextCommand) is negative on 32-bit
		// platforms for values of 0x80000000 and up.
		if next := uint64(hd.NextCommand); next%8 != 0 || next < wire.HeaderSize || next > uint64(len(rest)) {
			return nil, fmt.Errorf("%w: NextCommand %d in a %d-byte encrypted frame", ErrProtocol, next, len(rest))
		}
		// A NextCommand equal to the length ends the frame (MS-SMB2
		// footnote 236).
		rest = rest[hd.NextCommand:]
	}
	return plain, nil
}
