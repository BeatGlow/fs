package smbtest

import (
	"crypto/rand"
	"slices"
	"time"
)

// negotiateResult is the outcome of processing an SMB2 NEGOTIATE request.
type negotiateResult struct {
	status  uint32 // 0 on success, else the status of the ERROR response
	dialect uint16
	caps    uint32 // Capabilities sent in the response
	secMode uint16 // SecurityMode sent in the response
	body    []byte // response body after the header, when status is 0

	// The client's request fields that FSCTL_VALIDATE_NEGOTIATE_INFO
	// checks (3.3.5.15.12).
	clientDialects []uint16
	clientGUID     [16]byte
	clientSecMode  uint16
	clientCaps     uint32

	contexts clientContexts
}

// clientContexts holds what the server took from a 3.1.1
// NegotiateContextList.
type clientContexts struct {
	sawEncryption bool
	cipher        uint16
	sawSigning    bool
	signing       uint16
}

// negotiate processes the NEGOTIATE request msg (header included) as
// [MS-SMB2] 3.3.5.4 describes and builds the response body (2.2.4).
func (o *Options) negotiate(msg []byte, now time.Time) negotiateResult {
	fail := func(status uint32) negotiateResult { return negotiateResult{status: status} }

	// 3.3.5.2.4: a signed NEGOTIATE request fails.
	if le.Uint32(msg[16:])&flagSigned != 0 {
		return fail(StatusInvalidParameter)
	}
	body := msg[headerSize:]
	if len(body) < negotiateRequestSize || le.Uint16(body) != negotiateRequestSize {
		return fail(StatusInvalidParameter)
	}
	dialectCount := int(le.Uint16(body[2:]))
	clientCaps := le.Uint32(body[8:])
	if dialectCount == 0 {
		return fail(StatusInvalidParameter)
	}
	dialectsEnd := negotiateRequestSize + 2*dialectCount
	if len(body) < dialectsEnd {
		return fail(StatusInvalidParameter)
	}
	offered := make([]uint16, dialectCount)
	for i := range offered {
		offered[i] = le.Uint16(body[negotiateRequestSize+2*i:])
	}

	// 3.3.5.4: select the greatest common dialect.
	var dialect uint16
	for _, d := range o.Dialects {
		if d > dialect && slices.Contains(offered, d) {
			dialect = d
		}
	}
	if dialect == 0 {
		return fail(StatusNotSupported)
	}

	var cc clientContexts
	if dialect == Dialect311 {
		ctxOffset := int(le.Uint32(body[28:]))
		ctxCount := int(le.Uint16(body[32:]))
		var status uint32
		cc, status = o.parseContexts(msg, ctxOffset, ctxCount, headerSize+dialectsEnd)
		if status != 0 {
			return fail(status)
		}
	}

	resp := o.negotiateBody(dialect, clientCaps, cc, now)
	return negotiateResult{
		dialect:        dialect,
		caps:           le.Uint32(resp[24:]),
		secMode:        le.Uint16(resp[2:]),
		body:           resp,
		clientDialects: offered,
		clientGUID:     [16]byte(body[12:28]),
		clientSecMode:  le.Uint16(body[4:]),
		clientCaps:     clientCaps,
		contexts:       cc,
	}
}

// parseContexts walks the NegotiateContextList of a 3.1.1 request and
// applies the checks of 3.3.5.4. offset and minOffset count from the start
// of the SMB2 header; minOffset is the end of the Dialects array.
func (o *Options) parseContexts(msg []byte, offset, count, minOffset int) (clientContexts, uint32) {
	var cc clientContexts
	// 2.2.3: the first context is 8-byte aligned and follows Dialects.
	if offset%8 != 0 || offset < minOffset {
		return cc, StatusInvalidParameter
	}
	type ctx struct {
		typ  uint16
		data []byte
	}
	var list []ctx
	off := offset
	for i := range count {
		if i > 0 {
			off = align8(off)
		}
		if off+8 > len(msg) {
			return cc, StatusInvalidParameter
		}
		typ := le.Uint16(msg[off:])
		n := int(le.Uint16(msg[off+2:]))
		if off+8+n > len(msg) {
			return cc, StatusInvalidParameter
		}
		list = append(list, ctx{typ: typ, data: msg[off+8 : off+8+n]})
		off += 8 + n
	}

	seen := map[uint16]int{}
	for _, c := range list {
		seen[c.typ]++
	}
	if seen[ContextPreauthIntegrity] != 1 {
		return cc, StatusInvalidParameter
	}
	for _, t := range []uint16{ContextEncryption, ContextCompression, ContextRDMATransform, ContextSigning} {
		if seen[t] > 1 {
			return cc, StatusInvalidParameter
		}
	}

	for _, c := range list {
		switch c.typ {
		case ContextPreauthIntegrity:
			ids, ok := idList(c.data, 4)
			if !ok || len(ids) == 0 || len(c.data) < 4+2*len(ids)+int(le.Uint16(c.data[2:])) {
				return cc, StatusInvalidParameter
			}
			if !slices.Contains(ids, HashSHA512) {
				return cc, StatusNoPreauthIntegrityHashOverlap
			}
		case ContextEncryption:
			ids, ok := idList(c.data, 2)
			if !ok {
				return cc, StatusInvalidParameter
			}
			cc.sawEncryption = true
			cc.cipher = pick(o.Ciphers, ids, 0)
		case ContextSigning:
			ids, ok := idList(c.data, 2)
			if !ok || len(ids) == 0 {
				return cc, StatusInvalidParameter
			}
			cc.sawSigning = true
			// 3.3.5.4: no common algorithm selects AES-CMAC.
			cc.signing = pick(o.SigningAlgorithms, ids, SigningAESCMAC)
		default:
			// Compression, RDMA transform and transport capabilities are
			// not supported, so 3.3.5.4 says to ignore them, as it does
			// netname and unknown contexts.
		}
	}
	return cc, 0
}

// idList reads a 16-bit count at data[0:2] and that many 16-bit IDs starting
// at data[start:]. ok is false if data is too short.
func idList(data []byte, start int) (ids []uint16, ok bool) {
	if len(data) < start {
		return nil, false
	}
	n := int(le.Uint16(data))
	if len(data) < start+2*n {
		return nil, false
	}
	ids = make([]uint16, n)
	for i := range ids {
		ids[i] = le.Uint16(data[start+2*i:])
	}
	return ids, true
}

// pick returns the first entry of pref that offered contains, or none.
func pick(pref, offered []uint16, none uint16) uint16 {
	for _, p := range pref {
		if slices.Contains(offered, p) {
			return p
		}
	}
	return none
}

// capabilities masks o.Capabilities for dialect and the client's
// capabilities as 3.3.5.4 requires.
func (o *Options) capabilities(dialect uint16, client uint32) uint32 {
	caps := o.Capabilities
	out := caps & CapDFS
	if dialect != Dialect202 {
		// LARGE_MTU depends on Connection.SupportsMultiCredit, which
		// 3.3.5.4 ties to TCP port 445. The test listener is Direct TCP on
		// another port; it is treated as if it were 445.
		out |= caps & (CapLeasing | CapLargeMTU)
	}
	if dialect >= Dialect300 {
		out |= caps & client & (CapMultiChannel | CapPersistentHandles | CapDirectoryLeasing)
	}
	if (dialect == Dialect300 || dialect == Dialect302) && slices.Contains(o.Ciphers, CipherAES128CCM) {
		// Only if the server supports AES-128-CCM.
		out |= caps & client & CapEncryption
	}
	if dialect == Dialect311 {
		out |= caps & client & CapNotifications
	}
	return out
}

// negotiateBody builds an SMB2 NEGOTIATE Response body (2.2.4).
func (o *Options) negotiateBody(dialect uint16, clientCaps uint32, cc clientContexts, now time.Time) []byte {
	const fixed = negotiateResponseSize - 1 // 64 bytes before Buffer
	b := make([]byte, fixed, fixed+len(o.SecurityBuffer)+128)

	mode := uint16(signingEnabled)
	if o.SigningRequired {
		mode |= signingRequired
	}
	le.PutUint16(b[0:], negotiateResponseSize)
	le.PutUint16(b[2:], mode)
	le.PutUint16(b[4:], dialect)
	copy(b[8:24], o.ServerGUID[:])
	le.PutUint32(b[24:], o.capabilities(dialect, clientCaps))
	le.PutUint32(b[28:], o.MaxTransactSize)
	le.PutUint32(b[32:], o.MaxReadSize)
	le.PutUint32(b[36:], o.MaxWriteSize)
	le.PutUint64(b[40:], fileTime(now))
	// ServerStartTime (b[48:56]) stays 0, as 3.3.5.4 recommends.
	le.PutUint16(b[56:], headerSize+fixed)
	le.PutUint16(b[58:], uint16(len(o.SecurityBuffer))) //nolint:gosec // resolved caps it at 65535
	b = append(b, o.SecurityBuffer...)

	if dialect != Dialect311 {
		return b
	}

	var contexts [][]byte
	salt := make([]byte, PreauthSaltSize)
	rand.Read(salt) // never returns an error (crypto/rand docs)
	pre := make([]byte, 6, 6+len(salt))
	le.PutUint16(pre[0:], 1)
	le.PutUint16(pre[2:], PreauthSaltSize)
	le.PutUint16(pre[4:], HashSHA512)
	contexts = append(contexts, negotiateContext(ContextPreauthIntegrity, append(pre, salt...)))
	if cc.sawEncryption {
		contexts = append(contexts, negotiateContext(ContextEncryption, le.AppendUint16([]byte{1, 0}, cc.cipher)))
	}
	if cc.sawSigning {
		contexts = append(contexts, negotiateContext(ContextSigning, le.AppendUint16([]byte{1, 0}, cc.signing)))
	}

	// Offsets count from the start of the SMB2 header (2.2.4), which is
	// 8-byte aligned, so align on headerSize+len(b).
	le.PutUint16(b[6:], uint16(len(contexts))) //nolint:gosec // at most 3
	for i, c := range contexts {
		pad := align8(headerSize+len(b)) - (headerSize + len(b))
		b = append(b, make([]byte, pad)...)
		if i == 0 {
			le.PutUint32(b[60:], uint32(headerSize+len(b))) //nolint:gosec // under 64 KiB
		}
		b = append(b, c...)
	}
	return b
}

// negotiateContext encodes one SMB2_NEGOTIATE_CONTEXT (2.2.3.1).
func negotiateContext(typ uint16, data []byte) []byte {
	c := make([]byte, 8, 8+len(data))
	le.PutUint16(c[0:], typ)
	le.PutUint16(c[2:], uint16(len(data))) //nolint:gosec // context data is a few bytes
	return append(c, data...)
}
