package session

import (
	"sync"

	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
)

// signer signs requests and verifies responses of one session. The
// sending goroutines and the reader share it.
type signer struct {
	mu sync.Mutex
	s  *smbcrypto.Signer
}

// sign signs a request; cancel selects the CANCEL nonce bit of AES-GMAC.
func (g *signer) sign(msg []byte, cancel bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.s.Sign(msg, false, cancel)
}

func (g *signer) verify(msg []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.s.Verify(msg, true, false)
}

// setSigner starts signing everything sent and verifying everything
// received for session id.
func (c *Conn) setSigner(id uint64, s *smbcrypto.Signer) {
	c.mu.Lock()
	c.signers[id] = &signer{s: s}
	c.mu.Unlock()
}

// dropSigner forgets session id's signer once the session is gone.
func (c *Conn) dropSigner(id uint64) {
	c.mu.Lock()
	delete(c.signers, id)
	c.mu.Unlock()
}
