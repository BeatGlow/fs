package ntlm

import (
	encasn1 "encoding/asn1"
	"errors"
)

// OID identifies NTLM as a GSS-API mechanism inside SPNEGO
// (1.3.6.1.4.1.311.2.2.10).
var OID = encasn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}

var (
	// ErrMalformed reports a server message that does not follow the
	// MS-NLMP section 2.2 syntax: bad signature, wrong type, a field outside
	// the message, or a broken AV_PAIR list.
	ErrMalformed = errors.New("ntlm: malformed message")

	// ErrNoKey reports a MIC operation on a context that has no session key,
	// such as an anonymous one.
	ErrNoKey = errors.New("ntlm: no session key")

	// ErrUnsupported reports a CHALLENGE_MESSAGE whose choices are too weak
	// for an NTLMv2 Client (MS-NLMP section 3.1.5.1.2): no extended session
	// security, no signing, or a TargetInfo without the NetBIOS computer and
	// domain names.
	ErrUnsupported = errors.New("ntlm: server's security choices not accepted")

	// ErrBadMIC reports a server mechListMIC that does not match the one
	// computed with the server signing key.
	ErrBadMIC = errors.New("ntlm: bad MIC")
)

// NegotiateFlags bits (MS-NLMP section 2.2.2.5). The letters in the comments
// are the bit names the specification's diagram uses.
const (
	NegotiateUnicode                 = 0x00000001 // A, NTLMSSP_NEGOTIATE_UNICODE
	NegotiateOEM                     = 0x00000002 // B, NTLM_NEGOTIATE_OEM
	RequestTarget                    = 0x00000004 // C, NTLMSSP_REQUEST_TARGET
	NegotiateSign                    = 0x00000010 // D, NTLMSSP_NEGOTIATE_SIGN
	NegotiateSeal                    = 0x00000020 // E, NTLMSSP_NEGOTIATE_SEAL
	NegotiateDatagram                = 0x00000040 // F, NTLMSSP_NEGOTIATE_DATAGRAM
	NegotiateLMKey                   = 0x00000080 // G, NTLMSSP_NEGOTIATE_LM_KEY
	NegotiateNTLM                    = 0x00000200 // H, NTLMSSP_NEGOTIATE_NTLM
	NegotiateAnonymous               = 0x00000800 // J, anonymous connection
	NegotiateOEMDomainSupplied       = 0x00001000 // K, NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED
	NegotiateOEMWorkstationSupplied  = 0x00002000 // L, NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED
	NegotiateAlwaysSign              = 0x00008000 // M, NTLMSSP_NEGOTIATE_ALWAYS_SIGN
	TargetTypeDomain                 = 0x00010000 // N, NTLMSSP_TARGET_TYPE_DOMAIN
	TargetTypeServer                 = 0x00020000 // O, NTLMSSP_TARGET_TYPE_SERVER
	NegotiateExtendedSessionSecurity = 0x00080000 // P, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
	NegotiateIdentify                = 0x00100000 // Q, NTLMSSP_NEGOTIATE_IDENTIFY
	RequestNonNTSessionKey           = 0x00400000 // R, NTLMSSP_REQUEST_NON_NT_SESSION_KEY
	NegotiateTargetInfo              = 0x00800000 // S, NTLMSSP_NEGOTIATE_TARGET_INFO
	NegotiateVersion                 = 0x02000000 // T, NTLMSSP_NEGOTIATE_VERSION
	Negotiate128                     = 0x20000000 // U, NTLMSSP_NEGOTIATE_128
	NegotiateKeyExch                 = 0x40000000 // V, NTLMSSP_NEGOTIATE_KEY_EXCH
	Negotiate56                      = 0x80000000 // W, NTLMSSP_NEGOTIATE_56
)

// AV_PAIR identifiers (MS-NLMP section 2.2.2.1).
const (
	AvEOL             = 0x0000 // MsvAvEOL, ends the list
	AvNbComputerName  = 0x0001 // MsvAvNbComputerName, UTF-16LE
	AvNbDomainName    = 0x0002 // MsvAvNbDomainName, UTF-16LE
	AvDNSComputerName = 0x0003 // MsvAvDnsComputerName, UTF-16LE
	AvDNSDomainName   = 0x0004 // MsvAvDnsDomainName, UTF-16LE
	AvDNSTreeName     = 0x0005 // MsvAvDnsTreeName, UTF-16LE
	AvFlags           = 0x0006 // MsvAvFlags, 32-bit little-endian
	AvTimestamp       = 0x0007 // MsvAvTimestamp, FILETIME
	AvSingleHost      = 0x0008 // MsvAvSingleHost
	AvTargetName      = 0x0009 // MsvAvTargetName, UTF-16LE
	AvChannelBindings = 0x000A // MsvAvChannelBindings, MD5 hash
)

// Message types (MS-NLMP sections 2.2.1.1 to 2.2.1.3).
const (
	typeNegotiate    = 1
	typeChallenge    = 2
	typeAuthenticate = 3
)

// signature starts every NTLM message: "NTLMSSP" and a NUL byte.
var signature = [8]byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}

// MaxMessageSize caps the size of a server message the package decodes, in
// bytes. It matches the SPNEGO token cap.
const MaxMessageSize = 64 << 10

// maxAVPairs caps the number of AV_PAIR entries in a TargetInfo list,
// MsvAvEOL included.
const maxAVPairs = 64
