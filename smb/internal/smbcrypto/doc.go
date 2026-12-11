// Package smbcrypto implements the SMB-specific cryptography.
//
// It has the SP 800-108 key derivation of MS-SMB2 section 3.1.4.2, the SHA-512
// pre-authentication integrity hash, the signers for each dialect (HMAC-SHA256,
// AES-CMAC, AES-GMAC) and the choice of AEAD for encryption.
package smbcrypto
