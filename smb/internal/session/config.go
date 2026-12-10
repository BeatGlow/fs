package session

import (
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Config configures a connection. Zero values select the defaults.
type Config struct {
	// Dialects are offered in NEGOTIATE. Default: 2.0.2, 2.1, 3.0, 3.0.2
	// and 3.1.1. The order on the wire is ascending regardless.
	Dialects []wire.Dialect

	// RequireSigning sets SMB2_NEGOTIATE_SIGNING_REQUIRED instead of
	// SIGNING_ENABLED.
	RequireSigning bool

	// RequireEncryption encrypts every request of a user session and
	// refuses sessions that cannot be encrypted (2.x dialects, no shared
	// cipher, guest or anonymous) with ErrEncryptionUnavailable.
	RequireEncryption bool

	// ClientGUID identifies the client. Zero means a random one per
	// connection.
	ClientGUID [16]byte

	// ServerName is sent in the 3.1.1 NETNAME context: the host name the
	// user asked for, without port. Empty omits the context.
	ServerName string

	// Ciphers are offered in the 3.1.1 ENCRYPTION context, most preferred
	// first. Default: AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM.
	Ciphers []uint16

	// SigningAlgorithms are offered in the 3.1.1 SIGNING context, most
	// preferred first. Default: AES-GMAC, AES-CMAC, HMAC-SHA256.
	SigningAlgorithms []uint16

	// maxFrame is the largest transport frame accepted, in bytes.
	// Default [DefaultMaxFrame]; at most 2^24-1.
	maxFrame int

	// Logger receives Debug records.
	Logger logx.Logger
}

// AllDialects lists every dialect this client implements, ascending.
var AllDialects = []wire.Dialect{wire.Dialect202, wire.Dialect210, wire.Dialect300, wire.Dialect302, wire.Dialect311}

func (c Config) resolved() Config {
	if len(c.Dialects) == 0 {
		c.Dialects = AllDialects
	}
	if len(c.Ciphers) == 0 {
		c.Ciphers = []uint16{wire.CipherAES128GCM, wire.CipherAES128CCM, wire.CipherAES256GCM, wire.CipherAES256CCM}
	}
	if len(c.SigningAlgorithms) == 0 {
		c.SigningAlgorithms = []uint16{wire.SigningAESGMAC, wire.SigningAESCMAC, wire.SigningHMACSHA256}
	}
	if c.maxFrame <= 0 {
		c.maxFrame = defaultMaxFrame
	}
	c.maxFrame = min(c.maxFrame, maxFrameLength)
	return c
}
