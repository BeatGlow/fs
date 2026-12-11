package smbtest

import "encoding/binary"

// The server end of connection-oriented DCE/RPC ([C706] 12.6, [MS-RPCE]
// 2.2.2 and 3.3) on the srvsvc pipe, serving only NetrShareEnum of
// [MS-SRVS] without authentication.

// PDU types ([C706] 12.6, Table 12-1).
const (
	ptypeRequest      = 0
	ptypeResponse     = 2
	ptypeFault        = 3
	ptypeBind         = 11
	ptypeBindAck      = 12
	ptypeBindNak      = 13
	ptypeAlterContext = 14
	ptypeAlterResp    = 15
	ptypeShutdown     = 17
	ptypeCoCancel     = 18
	ptypeOrphaned     = 19
)

// pfc_flags bits ([C706] 12.6.3.1).
const (
	pfcFirstFrag      = 0x01
	pfcLastFrag       = 0x02
	pfcDidNotExecute  = 0x20
	pfcObjectUUID     = 0x80
	pfcFirstLastFrags = pfcFirstFrag | pfcLastFrag
)

// Sizes of the fixed parts of connection-oriented PDUs ([C706] 12.6.4).
const (
	rpcCommonSize   = 16 // the common header
	rpcRequestSize  = 24 // request header without the object UUID
	rpcResponseSize = 24 // response header
	rpcFaultSize    = 32 // fault PDU without stub data
	rpcBindSize     = 28 // bind header up to the first p_cont_elem_t
)

// Status codes ([C706] Appendix E and N.2, [MS-RPCE] 3.1.3.5.2) the
// server puts in fault PDUs.
const (
	ncaOpRngError          uint32 = 0x1C010002 // nca_s_op_rng_error
	ncaUnkIf               uint32 = 0x1C010003 // nca_s_unk_if
	ncaProtoError          uint32 = 0x1C01000B // nca_s_proto_error
	ncaInvalidPresContext  uint32 = 0x1C00001C // nca_s_invalid_pres_context_id
	ncaUnsupportedAuthnLvl uint32 = 0x1C00001D // nca_s_unsupported_authn_level
	rpcBadStubData         uint32 = 0x000006F7 // RPC_X_BAD_STUB_DATA
)

// Presentation context results and provider reasons ([C706] 12.6.3.1).
const (
	resultAcceptance        = 0
	resultProviderRejection = 2

	reasonAbstractSyntaxNotSupported = 1
	reasonTransferSyntaxNotSupported = 2
)

// bind_nak reject reasons ([C706] 12.6.3.1, [MS-RPCE] 2.2.2.5).
const (
	rejectProtocolVersion = 4 // PROTOCOL_VERSION_NOT_SUPPORTED: also any protocol error in a bind
	rejectAuthType        = 8 // authentication_type_not_recognized
)

// Fragment sizes. mustRecvFragSize is MustRecvFragSize for connection-
// oriented RPC ([C706] Appendix K); a bind that offers less, or 0 (no
// negotiation, 12.6.2), is treated as offering that. serverMaxFrag is the
// server's own desired size for both directions.
const (
	mustRecvFragSize = 1432
	serverMaxFrag    = 4280
)

// maxCallStub caps the stub data of one fragmented request the server
// reassembles.
const maxCallStub = 1 << 20

// opNetrShareEnum is the opnum of NetrShareEnum ([MS-SRVS] 3.1.4.8).
const opNetrShareEnum = 15

// srvsvcPipeAddress is the secondary address of the bind_ack: [MS-RPCE]
// 3.3.1.5.5 says it SHOULD be the primary endpoint, which [MS-SRVS] 2.1
// names.
const srvsvcPipeAddress = `\PIPE\srvsvc`

// syntaxID is a p_syntax_id_t ([C706] 12.6.3.1) as it appears on the wire
// with little-endian drep: the UUID ([C706] Appendix A) with its first
// three fields little-endian, then if_version with the major version in
// the low 16 bits.
type syntaxID [20]byte

var (
	// srvsvcSyntax is the srvsvc interface, version 3.0 ([MS-SRVS] 1.9,
	// 2.1): 4b324fc8-1670-01d3-1278-5a47bf6ee188.
	srvsvcSyntax = syntaxID{
		0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01,
		0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
		3, 0, 0, 0,
	}

	// ndrSyntax is the NDR transfer syntax, version 2 ([C706] Appendix I):
	// 8a885d04-1ceb-11c9-9fe8-08002b104860.
	ndrSyntax = syntaxID{
		0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
		0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
		2, 0, 0, 0,
	}
)

// rpcState is one association on a pipe open: the server's side of the
// connection-oriented protocol machine, reduced to what a test server
// needs.
type rpcState struct {
	bound    bool
	xmitFrag int    // the largest fragment the server sends
	recvFrag int    // the largest fragment the server accepts, as announced
	group    uint32 // assoc_group_id

	// contexts maps the presentation context IDs the client proposed to
	// whether the server accepted them.
	contexts map[uint16]bool

	// call is the request being reassembled from fragments, or nil.
	call *rpcCall
}

// rpcCall is a fragmented request in progress.
type rpcCall struct {
	callID uint32
	ctxID  uint16
	opnum  uint16
	stub   []byte
}

// rpcHandler is what the RPC layer needs from the server: the share list,
// the assoc_group_id for a new group and the maximum fragment override.
type rpcHandler struct {
	shares   []ShareInfo
	newGroup func() uint32
	maxFrag  uint16 // Options.RPCMaxFrag
}

// handle processes one complete PDU and returns the PDUs to send back, in
// order. pdu is exactly frag_length bytes long and at least 16.
func (st *rpcState) handle(h *rpcHandler, pdu []byte) [][]byte {
	order, littleEndian := pduOrder(pdu)
	callID := order.Uint32(pdu[12:])
	ptype := pdu[2]
	// 12.6.3.2: version 5.0 or 5.1. Only little-endian, ASCII and IEEE
	// data representations are accepted.
	valid := pdu[0] == 5 && pdu[1] <= 1 && littleEndian && pdu[4]&0x0F == 0 && pdu[5] == 0
	authLen := int(order.Uint16(pdu[10:]))
	switch ptype {
	case ptypeBind, ptypeAlterContext:
		if !valid || (ptype == ptypeBind) == st.bound {
			if ptype == ptypeBind {
				return [][]byte{bindNak(callID, rejectProtocolVersion)}
			}
			return [][]byte{faultPDU(callID, 0, ncaProtoError)}
		}
		if authLen != 0 {
			if ptype == ptypeBind {
				return [][]byte{bindNak(callID, rejectAuthType)}
			}
			return [][]byte{faultPDU(callID, 0, ncaUnsupportedAuthnLvl)}
		}
		return [][]byte{st.bind(h, pdu)}
	case ptypeRequest:
		if !valid || !st.bound {
			st.call = nil
			return [][]byte{faultPDU(callID, 0, ncaProtoError)}
		}
		return st.request(h, pdu, authLen)
	case ptypeOrphaned:
		if st.call != nil && st.call.callID == callID {
			st.call = nil
		}
		return nil
	case ptypeCoCancel:
		return nil
	default:
		return [][]byte{faultPDU(callID, 0, ncaProtoError)}
	}
}

// pduOrder returns the byte order of the PDU's integer fields from its
// drep ([C706] 14.1): the high nibble of the first octet is 1 for little
// endian and 0 for big endian.
func pduOrder(pdu []byte) (binary.ByteOrder, bool) {
	if pdu[4]&0xF0 == 0x10 {
		return binary.LittleEndian, true
	}
	return binary.BigEndian, false
}

// pduLength returns the frag_length of the PDU that starts with the 16
// bytes of hdr.
func pduLength(hdr []byte) int {
	order, _ := pduOrder(hdr)
	return int(order.Uint16(hdr[8:]))
}

// bind answers a bind or alter_context PDU ([C706] 12.6.4.1 to 12.6.4.4,
// [MS-RPCE] 3.3.1.5.6). Each proposed context is accepted if its abstract
// syntax is srvsvc 3.0 and NDR version 2 is among its transfer syntaxes;
// otherwise it is rejected with provider_rejection and the reason. A PDU
// too short for the list it announces, or one with fragmentation flags
// other than first and last, gets a bind_nak (bind) or fault
// (alter_context) instead.
func (st *rpcState) bind(h *rpcHandler, pdu []byte) []byte {
	callID := le.Uint32(pdu[12:])
	isBind := pdu[2] == ptypeBind
	malformed := func() []byte {
		if isBind {
			return bindNak(callID, rejectProtocolVersion)
		}
		return faultPDU(callID, 0, ncaProtoError)
	}
	if len(pdu) < rpcBindSize || pdu[3]&pfcFirstLastFrags != pfcFirstLastFrags {
		return malformed()
	}
	type result struct {
		result, reason uint16
		syntax         syntaxID
	}
	n := int(pdu[24])
	results := make([]result, 0, n)
	elems := map[uint16]bool{}
	p := pdu[rpcBindSize:]
	for range n {
		// p_cont_elem_t: p_cont_id, n_transfer_syn, reserved, the
		// abstract syntax and the transfer syntaxes.
		if len(p) < 24 {
			return malformed()
		}
		id, nts := le.Uint16(p), int(p[2])
		abstract := syntaxID(p[4:24])
		p = p[24:]
		if len(p) < 20*nts {
			return malformed()
		}
		r := result{result: resultProviderRejection, reason: reasonAbstractSyntaxNotSupported}
		if abstract == srvsvcSyntax {
			r.reason = reasonTransferSyntaxNotSupported
			for i := range nts {
				if syntaxID(p[20*i:20*i+20]) == ndrSyntax {
					r = result{result: resultAcceptance, syntax: ndrSyntax}
					break
				}
			}
		}
		p = p[20*nts:]
		results = append(results, r)
		elems[id] = r.result == resultAcceptance
	}

	ptype := byte(ptypeAlterResp)
	if isBind {
		// 12.6.2: the server transmits at most what the client can
		// receive, and receives at most what the client transmits.
		clientXmit, clientRecv := max(int(le.Uint16(pdu[16:])), mustRecvFragSize), max(int(le.Uint16(pdu[18:])), mustRecvFragSize)
		st.xmitFrag = min(clientRecv, serverMaxFrag)
		if h.maxFrag != 0 {
			st.xmitFrag = min(st.xmitFrag, int(h.maxFrag))
		}
		st.recvFrag = min(clientXmit, serverMaxFrag)
		st.group = le.Uint32(pdu[20:])
		if st.group == 0 {
			st.group = h.newGroup() // 12.6.3.6: a new association group
		}
		st.bound = true
		st.contexts = map[uint16]bool{}
		ptype = ptypeBindAck
	}
	for id, accepted := range elems {
		st.contexts[id] = accepted
	}

	b := rpcHeader(ptype, pfcFirstLastFrags, callID)
	b = le.AppendUint16(b, len16(st.xmitFrag))
	b = le.AppendUint16(b, len16(st.recvFrag))
	b = le.AppendUint32(b, st.group)
	// port_any_t: the length counts the terminating NUL. The
	// alter_context_resp carries an empty one, which C706 says is ignored.
	if isBind {
		b = le.AppendUint16(b, len16(len(srvsvcPipeAddress)+1))
		b = append(b, srvsvcPipeAddress...)
		b = append(b, 0)
	} else {
		b = le.AppendUint16(b, 0)
	}
	for len(b)%4 != 0 {
		b = append(b, 0) // pad2: restore 4-octet alignment
	}
	b = append(b, byte(len(results)), 0, 0, 0) //nolint:gosec // as many as n_context_elem, at most 255
	for _, r := range results {
		b = le.AppendUint16(b, r.result)
		b = le.AppendUint16(b, r.reason)
		b = append(b, r.syntax[:]...)
	}
	return finishPDU(b)
}

// request processes a request PDU ([C706] 12.6.4.9): it reassembles
// fragments and, at the last one, runs the call. authLen is the header's
// auth_length.
func (st *rpcState) request(h *rpcHandler, pdu []byte, authLen int) [][]byte {
	callID := le.Uint32(pdu[12:])
	if len(pdu) < rpcRequestSize {
		st.call = nil
		return [][]byte{faultPDU(callID, 0, ncaProtoError)}
	}
	flags := pdu[3]
	ctxID, opnum := le.Uint16(pdu[20:]), le.Uint16(pdu[22:])
	stubStart := rpcRequestSize
	if flags&pfcObjectUUID != 0 {
		stubStart += 16
	}
	if authLen != 0 {
		st.call = nil
		return [][]byte{faultPDU(callID, ctxID, ncaUnsupportedAuthnLvl)}
	}
	if len(pdu) < stubStart {
		st.call = nil
		return [][]byte{faultPDU(callID, ctxID, ncaProtoError)}
	}
	stub := pdu[stubStart:]

	// 12.6.2: fragments of one call arrive in order, the first with
	// PFC_FIRST_FRAG and the last with PFC_LAST_FRAG.
	switch {
	case flags&pfcFirstFrag != 0:
		if st.call != nil {
			st.call = nil
			return [][]byte{faultPDU(callID, ctxID, ncaProtoError)}
		}
		st.call = &rpcCall{callID: callID, ctxID: ctxID, opnum: opnum}
	case st.call == nil || st.call.callID != callID:
		st.call = nil
		return [][]byte{faultPDU(callID, ctxID, ncaProtoError)}
	}
	call := st.call
	if len(call.stub)+len(stub) > maxCallStub {
		st.call = nil
		return [][]byte{faultPDU(callID, ctxID, ncaProtoError)}
	}
	call.stub = append(call.stub, stub...)
	if flags&pfcLastFrag == 0 {
		return nil
	}
	st.call = nil

	accepted, known := st.contexts[call.ctxID]
	switch {
	case !known:
		return [][]byte{faultPDU(callID, call.ctxID, ncaInvalidPresContext)}
	case !accepted:
		return [][]byte{faultPDU(callID, call.ctxID, ncaUnkIf)}
	case call.opnum != opNetrShareEnum:
		return [][]byte{faultPDU(callID, call.ctxID, ncaOpRngError)}
	}
	q, err := decodeShareEnum(call.stub)
	if err != nil {
		return [][]byte{faultPDU(callID, call.ctxID, rpcBadStubData)}
	}
	return responsePDUs(callID, call.ctxID, st.xmitFrag, encodeShareEnum(q, h.shares))
}

// responsePDUs splits the stub data of a response into response PDUs of
// at most xmitFrag bytes ([C706] 12.6.2, 12.6.4.10). Every fragment but
// the last carries a multiple of 8 stub bytes, so the NDR alignment of
// the stream is the same in every fragment. alloc_hint is the number of
// stub bytes from this fragment to the end.
func responsePDUs(callID uint32, ctxID uint16, xmitFrag int, stub []byte) [][]byte {
	per := (xmitFrag - rpcResponseSize) &^ 7
	var out [][]byte
	for first := true; first || len(stub) > 0; first = false {
		n := min(per, len(stub))
		var flags byte
		if first {
			flags |= pfcFirstFrag
		}
		if n == len(stub) {
			flags |= pfcLastFrag
		}
		b := rpcHeader(ptypeResponse, flags, callID)
		b = le.AppendUint32(b, len32(len(stub))) // alloc_hint
		b = le.AppendUint16(b, ctxID)
		b = append(b, 0, 0) // cancel_count, reserved
		b = append(b, stub[:n]...)
		out = append(out, finishPDU(b))
		stub = stub[n:]
	}
	return out
}

// faultPDU builds a fault PDU ([C706] 12.6.4.7) with a run-time status and
// no stub data. The server faults only before running the call, so
// PFC_DID_NOT_EXECUTE is set.
func faultPDU(callID uint32, ctxID uint16, status uint32) []byte {
	b := rpcHeader(ptypeFault, pfcFirstLastFrags|pfcDidNotExecute, callID)
	b = le.AppendUint32(b, 0) // alloc_hint
	b = le.AppendUint16(b, ctxID)
	b = append(b, 0, 0) // cancel_count, reserved
	b = le.AppendUint32(b, status)
	b = le.AppendUint32(b, 0) // reserved2
	return finishPDU(b)
}

// bindNak builds a bind_nak PDU ([C706] 12.6.4.5): the reject reason and
// the list of supported protocol versions, which holds only 5.0.
func bindNak(callID uint32, reason uint16) []byte {
	b := rpcHeader(ptypeBindNak, pfcFirstLastFrags, callID)
	b = le.AppendUint16(b, reason)
	b = append(b, 1, 5, 0) // n_protocols, major, minor
	return finishPDU(b)
}

// rpcHeader starts a PDU with the common header ([C706] 12.6.3.1): version
// 5.0, little-endian ASCII IEEE drep, and frag_length and auth_length 0
// until finishPDU.
func rpcHeader(ptype, flags byte, callID uint32) []byte {
	b := make([]byte, rpcCommonSize, 64)
	b[0], b[1], b[2], b[3] = 5, 0, ptype, flags
	b[4] = 0x10 // drep: little-endian integers, ASCII characters, IEEE floats
	le.PutUint32(b[12:], callID)
	return b
}

// finishPDU sets frag_length.
func finishPDU(b []byte) []byte {
	le.PutUint16(b[8:], len16(len(b)))
	return b
}
