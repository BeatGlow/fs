package session

import (
	"fmt"
	"time"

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

	// Encryption says when requests are encrypted beyond what the server
	// demands. The zero value, [EncryptAuto], encrypts every request of a
	// session that has keys.
	Encryption EncryptionMode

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

	// CallTimeout bounds the wait for each response from when the request
	// is sent (MS-SMB2 section 3.2.6.1). The first interim STATUS_PENDING
	// response, which must arrive within that time, extends the limit to
	// eight times CallTimeout from its arrival; further interim responses
	// do not extend it again. A request that times out is cancelled and
	// fails with [ErrTimeout]. Zero means no limit.
	CallTimeout time.Duration

	// MaxInFlight bounds the frames waiting for responses at once; a
	// compound chain counts once. Default [DefaultMaxInFlight].
	MaxInFlight int

	// maxFrame is the largest transport frame accepted, in bytes.
	// Default defaultMaxFrame; at most 2^24-1.
	maxFrame int

	// Logger receives Debug records.
	Logger logx.Logger
}

// DefaultMaxInFlight is the default of Config.MaxInFlight.
const DefaultMaxInFlight = 32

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
	if c.MaxInFlight <= 0 {
		c.MaxInFlight = DefaultMaxInFlight
	}
	if c.maxFrame <= 0 {
		c.maxFrame = defaultMaxFrame
	}
	c.maxFrame = min(c.maxFrame, maxFrameLength)
	return c
}

// EncryptionMode says when a session's requests are encrypted. Whatever
// the mode, the client encrypts what the server demands: every request of
// a session it marks as encrypted, and every request on a share that asks
// for it.
type EncryptionMode int

// Encryption modes. The zero value is [EncryptAuto].
const (
	// EncryptAuto encrypts every request of a session that has keys: a
	// user session on SMB 3.x with a cipher both sides support. Guest and
	// anonymous sessions, and 2.x connections, stay in the clear.
	EncryptAuto EncryptionMode = iota

	// EncryptOn encrypts every request and refuses sessions that cannot be
	// encrypted (2.x dialects, no shared cipher, guest or anonymous) with
	// ErrEncryptionUnavailable.
	EncryptOn

	// EncryptOff encrypts only what the server demands.
	EncryptOff
)

// String returns the mode name used in URLs.
func (m EncryptionMode) String() string {
	switch m {
	case EncryptAuto:
		return "auto"
	case EncryptOn:
		return "on"
	case EncryptOff:
		return "off"
	}
	return fmt.Sprintf("EncryptionMode(%d)", int(m))
}

// MarshalText implements encoding.TextMarshaler.
func (m EncryptionMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (m *EncryptionMode) UnmarshalText(b []byte) error {
	switch string(b) {
	case "auto":
		*m = EncryptAuto
	case "on":
		*m = EncryptOn
	case "off":
		*m = EncryptOff
	default:
		return fmt.Errorf("unknown encryption mode %q (want auto, on or off)", b)
	}
	return nil
}
