package smbtest

// decodeRequest fills a [Request] log entry from a request message. It reads
// the fields independently of the command handlers and leaves a field zero
// if the message is too short to carry it.
func decodeRequest(h header, msg []byte) Request {
	r := Request{
		Command:   h.command,
		MessageID: h.messageID,
		Raw:       msg,
		SessionID: h.sessionID,
		TreeID:    h.treeID,
		Related:   h.flags&flagRelated != 0,
		Signed:    h.flags&flagSigned != 0,
	}
	if h.command == CommandCancel && h.flags&flagAsyncCommand != 0 {
		r.AsyncID = h.asyncID
	}
	body := msg[headerSize:]
	has := func(n int) bool { return len(body) >= n }
	switch h.command {
	case CommandCreate:
		if !has(56) {
			break
		}
		r.OplockLevel = body[3]
		r.ImpersonationLevel = le.Uint32(body[4:])
		r.DesiredAccess = le.Uint32(body[24:])
		r.ShareAccess = le.Uint32(body[32:])
		r.CreateDisposition = le.Uint32(body[36:])
		r.CreateOptions = le.Uint32(body[40:])
		if b, ok := span(msg, int(le.Uint16(body[44:])), int(le.Uint16(body[46:]))); ok {
			r.Name = fromUTF16le(b)
		}
		if n, ok := createContexts(msg, int(le.Uint32(body[48:])), int(le.Uint32(body[52:]))); ok {
			r.CreateContexts = n
		}
	case CommandQueryInfo:
		if has(4) {
			r.InfoType, r.InfoClass = body[2], body[3]
		}
	case CommandQueryDirectory:
		if !has(32) {
			break
		}
		r.InfoClass, r.Flags = body[2], body[3]
		if b, ok := span(msg, int(le.Uint16(body[24:])), int(le.Uint16(body[26:]))); ok {
			r.Pattern = fromUTF16le(b)
		}
	case CommandChangeNotify:
		if has(32) {
			r.NotifyFlags = le.Uint16(body[2:])
			r.Length = le.Uint32(body[4:])
			r.CompletionFilter = le.Uint32(body[24:])
		}
	case CommandRead:
		if has(16) {
			r.Length = le.Uint32(body[4:])
			r.Offset = le.Uint64(body[8:])
		}
	case CommandIoctl:
		if has(8) {
			r.CtlCode = le.Uint32(body[4:])
		}
	case CommandSessionSetup:
		if !has(16) {
			break
		}
		if b, ok := span(msg, int(le.Uint16(body[12:])), int(le.Uint16(body[14:]))); ok {
			_, mic, err := parseNegTokenResp(b)
			r.MechListMIC = err == nil && mic != nil
		}
	case CommandTreeConnect:
		if !has(8) {
			break
		}
		if b, ok := span(msg, int(le.Uint16(body[4:])), int(le.Uint16(body[6:]))); ok {
			r.Path = fromUTF16le(b)
		}
	}
	return r
}

// span returns msg[off:off+n] if it lies inside msg.
func span(msg []byte, off, n int) ([]byte, bool) {
	if off < 0 || n < 0 || off > len(msg) || n > len(msg)-off {
		return nil, false
	}
	return msg[off : off+n], true
}

// createContexts walks the SMB2_CREATE_CONTEXT list ([MS-SMB2] 2.2.13.2)
// of length n at msg[off:] and returns how many contexts it holds. ok is
// false if the list is malformed: a context outside the list, a Next that
// is not 8-byte aligned, a NameLength under 4 (3.3.5.9) or a name or data
// buffer outside its context.
func createContexts(msg []byte, off, n int) (count int, ok bool) {
	if n == 0 {
		return 0, true
	}
	list, valid := span(msg, off, n)
	if !valid || off%8 != 0 {
		return 0, false
	}
	for {
		if len(list) < 16 {
			return 0, false
		}
		next := int(le.Uint32(list[0:]))
		size := len(list)
		if next != 0 {
			if next%8 != 0 || next < 16 || next > len(list) {
				return 0, false
			}
			size = next
		}
		nameOff, nameLen := int(le.Uint16(list[4:])), int(le.Uint16(list[6:]))
		dataOff, dataLen := int(le.Uint16(list[10:])), int(le.Uint32(list[12:]))
		if nameLen < 4 {
			return 0, false
		}
		if _, valid := span(list[:size], nameOff, nameLen); !valid {
			return 0, false
		}
		if _, valid := span(list[:size], dataOff, dataLen); dataLen > 0 && !valid {
			return 0, false
		}
		count++
		if next == 0 {
			return count, true
		}
		list = list[next:]
	}
}
