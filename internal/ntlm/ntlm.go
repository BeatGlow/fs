package ntlm

import (
	"encoding/asn1"
	"errors"
)

// oidNTLM identifies NTLM as a GSS-API mechanism inside SPNEGO
// (1.3.6.1.4.1.311.2.2.10).
var oidNTLM = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}

var (
	// errMalformed reports a server message that does not follow the
	// MS-NLMP section 2.2 syntax: bad signature, wrong type, a field outside
	// the message, or a broken AV_PAIR list.
	errMalformed = errors.New("ntlm: malformed message")

	// errNoKey reports a MIC operation on a context that has no session key,
	// such as an anonymous one.
	errNoKey = errors.New("ntlm: no session key")

	// errUnsupported reports a CHALLENGE_MESSAGE whose choices are too weak
	// for an NTLMv2 [Client] (MS-NLMP section 3.1.5.1.2): no extended session
	// security, no signing, or a TargetInfo without the NetBIOS computer and
	// domain names.
	errUnsupported = errors.New("ntlm: server's security choices not accepted")

	// errBadMIC reports a server mechListMIC that does not match the one
	// computed with the server signing key.
	errBadMIC = errors.New("ntlm: bad MIC")
)

// NegotiateFlags bits (MS-NLMP section 2.2.2.5). The letters in the comments
// are the bit names the specification's diagram uses.
const (
	NegotiateUnicode                 = 0x00000001 // A, NTLMSSP_NEGOTIATE_UNICODE
	negotiateOEM                     = 0x00000002 // B, NTLM_NEGOTIATE_OEM
	requestTarget                    = 0x00000004 // C, NTLMSSP_REQUEST_TARGET
	negotiateSign                    = 0x00000010 // D, NTLMSSP_NEGOTIATE_SIGN
	negotiateSeal                    = 0x00000020 // E, NTLMSSP_NEGOTIATE_SEAL
	negotiateLMKey                   = 0x00000080 // G, NTLMSSP_NEGOTIATE_LM_KEY
	NegotiateNTLM                    = 0x00000200 // H, NTLMSSP_NEGOTIATE_NTLM
	negotiateAnonymous               = 0x00000800 // J, anonymous connection
	negotiateOEMDomainSupplied       = 0x00001000 // K, NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED
	negotiateOEMWorkstationSupplied  = 0x00002000 // L, NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED
	NegotiateAlwaysSign              = 0x00008000 // M, NTLMSSP_NEGOTIATE_ALWAYS_SIGN
	negotiateExtendedSessionSecurity = 0x00080000 // P, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
	negotiateTargetInfo              = 0x00800000 // S, NTLMSSP_NEGOTIATE_TARGET_INFO
	negotiateVersion                 = 0x02000000 // T, NTLMSSP_NEGOTIATE_VERSION
	negotiate128                     = 0x20000000 // U, NTLMSSP_NEGOTIATE_128
	negotiateKeyExch                 = 0x40000000 // V, NTLMSSP_NEGOTIATE_KEY_EXCH
	negotiate56                      = 0x80000000 // W, NTLMSSP_NEGOTIATE_56
)

// AV_PAIR identifiers (MS-NLMP section 2.2.2.1).
const (
	avEOL             = 0x0000 // MsvAvEOL, ends the list
	avNbComputerName  = 0x0001 // MsvAvNbComputerName, UTF-16LE
	avNbDomainName    = 0x0002 // MsvAvNbDomainName, UTF-16LE
	avDNSComputerName = 0x0003 // MsvAvDnsComputerName, UTF-16LE
	avDNSDomainName   = 0x0004 // MsvAvDnsDomainName, UTF-16LE
	avDNSTreeName     = 0x0005 // MsvAvDnsTreeName, UTF-16LE
	avFlags           = 0x0006 // MsvAvFlags, 32-bit little-endian
	avTimestamp       = 0x0007 // MsvAvTimestamp, FILETIME
	avSingleHost      = 0x0008 // MsvAvSingleHost
	avTargetName      = 0x0009 // MsvAvTargetName, UTF-16LE
	avChannelBindings = 0x000A // MsvAvChannelBindings, MD5 hash
)

// Message types (MS-NLMP sections 2.2.1.1 to 2.2.1.3).
const (
	typeNegotiate    = 1
	typeChallenge    = 2
	typeAuthenticate = 3
)

// signature starts every NTLM message: "NTLMSSP" and a NUL byte.
var signature = [8]byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}

// maxMessageSize caps the size of a server message the package decodes, in
// bytes. It matches the SPNEGO token cap.
const maxMessageSize = 64 << 10

// maxTargetName caps the length of the target name [NewClient] sends, in
// UTF-16 code units. "cifs/" and a 255-character DNS name fit with room
// to spare.
const maxTargetName = 1024

// maxAVPairs caps the number of AV_PAIR entries in a TargetInfo list,
// MsvAvEOL included.
const maxAVPairs = 64
