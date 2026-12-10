package smbtest

import (
	"io"
	"io/fs"
)

// READ and IOCTL ([MS-SMB2] 3.3.5.12 and 3.3.5.15).

// FSCTL codes ([MS-SMB2] 2.2.31, [MS-FSCC] 2.3).
const (
	fsctlDFSGetReferrals        uint32 = 0x00060194
	fsctlDFSGetReferralsEx      uint32 = 0x000601B0
	fsctlPipeWait               uint32 = 0x00110018
	fsctlQueryNetworkInterfaces uint32 = 0x001401FC
	fsctlValidateNegotiateInfo  uint32 = 0x00140204
	fsctlGetReparsePoint        uint32 = 0x000900A8

	ioctlIsFSCTL = 0x00000001 // 2.2.31 SMB2_0_IOCTL_IS_FSCTL
)

// readDataOffset is the READ response DataOffset: the data follows the
// 16-byte fixed part of the response.
const readDataOffset = headerSize + 16

// read processes READ (3.3.5.12).
func (c *conn) read(ctx *reqCtx, sess *session) result {
	body := ctx.body
	if !checkBody(body, 49) {
		return fail(StatusInvalidParameter)
	}
	fid, status := ctx.fileID(16)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	if o.granted&fileReadData == 0 {
		return fail(StatusAccessDenied)
	}
	length := le.Uint32(body[4:])
	offset := le.Uint64(body[8:])
	minCount := le.Uint32(body[32:])
	channel := le.Uint32(body[36:])
	if length > c.s.opts.MaxReadSize || !c.checkCharge(ctx.h, uint64(length)) {
		return fail(StatusInvalidParameter)
	}
	if c.dialect >= Dialect300 && channel != 0 {
		return fail(StatusInvalidParameter) // RDMA channels need an RDMA transport
	}
	if o.pipe != nil {
		return pipeRead(o, length, minCount)
	}
	if o.isDir {
		return fail(StatusInvalidDeviceRequest)
	}
	var data []byte
	if !o.isLink { // a symbolic link opened as itself has no data
		var err error
		data, err = readAt(o.tree.fsys, o.path, offset, length)
		if err != nil {
			return fail(statusFor(err, StatusFileClosed))
		}
	}
	// 2.2.20: zero bytes is STATUS_END_OF_FILE, and so is less than
	// MinimumCount (3.3.5.12).
	if len(data) == 0 || uint64(len(data)) < uint64(minCount) {
		return fail(StatusEndOfFile)
	}
	b := make([]byte, 16, 16+len(data))
	le.PutUint16(b[0:], 17)
	b[2] = readDataOffset
	le.PutUint32(b[4:], len32(len(data)))
	return ok(append(b, data...))
}

// readAt reads up to n bytes at off from the named file.
func readAt(fsys fs.FS, name string, off uint64, n uint32) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := uint64(fi.Size()) //nolint:gosec // sizes are non-negative
	if off >= size {
		return nil, nil
	}
	buf := make([]byte, min(uint64(n), size-off))
	if ra, ok := f.(io.ReaderAt); ok {
		k, err := ra.ReadAt(buf, int64(off)) //nolint:gosec // off < size
		if err != nil && err != io.EOF {     //nolint:errorlint // io.ReaderAt returns io.EOF itself
			return nil, err
		}
		return buf[:k], nil
	}
	if s, ok := f.(io.Seeker); ok {
		if _, err := s.Seek(int64(off), io.SeekStart); err != nil { //nolint:gosec // off < size
			return nil, err
		}
	} else if _, err := io.CopyN(io.Discard, f, int64(off)); err != nil { //nolint:gosec // off < size
		return nil, err
	}
	k, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF { //nolint:errorlint // io.ReadFull returns it itself
		return nil, err
	}
	return buf[:k], nil
}

// ioctl processes IOCTL (3.3.5.15). Only FSCTL_GET_REPARSE_POINT and, on
// a pipe, FSCTL_PIPE_TRANSCEIVE are implemented.
func (c *conn) ioctl(ctx *reqCtx, sess *session) result {
	body := ctx.body
	if !checkBody(body, 57) {
		return fail(StatusInvalidParameter)
	}
	ctl := le.Uint32(body[4:])
	if le.Uint32(body[48:]) != ioctlIsFSCTL {
		return fail(StatusNotSupported)
	}
	switch ctl {
	case fsctlDFSGetReferrals, fsctlDFSGetReferralsEx, fsctlQueryNetworkInterfaces, fsctlValidateNegotiateInfo, fsctlPipeWait:
		if [16]byte(body[8:24]) != allOnes {
			return fail(StatusInvalidParameter)
		}
		if ctl == fsctlValidateNegotiateInfo && c.s.opts.implements3x() {
			return c.validateNegotiate(ctx)
		}
		return fail(StatusNotSupported)
	}
	fid, status := ctx.fileID(8)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	inOff, inCount := le.Uint32(body[24:]), le.Uint32(body[28:])
	maxIn, outCount, maxOut := le.Uint32(body[32:]), le.Uint32(body[40:]), le.Uint32(body[44:])
	limit := c.s.opts.MaxTransactSize
	if inCount > limit || maxIn > limit || maxOut > limit {
		return fail(StatusInvalidParameter)
	}
	if inCount != 0 {
		end := uint64(inOff) + uint64(inCount)
		if (inOff > 0 && inOff < headerSize+56) || inOff%8 != 0 || end > uint64(len(ctx.msg)) {
			return fail(StatusInvalidParameter)
		}
	}
	if !c.checkCharge(ctx.h, max(uint64(inCount)+uint64(outCount), uint64(maxIn)+uint64(maxOut))) {
		return fail(StatusInvalidParameter)
	}
	if ctl == fsctlPipeTransceive {
		if o.pipe == nil {
			return fail(StatusNotSupported) // 3.3.5.15.3: not a named pipe share
		}
		in, _ := span(ctx.msg, int(inOff), int(inCount))
		return c.pipeTransceive(o, fid, in, maxOut)
	}
	if ctl != fsctlGetReparsePoint {
		return fail(StatusNotSupported)
	}
	if !o.isLink {
		return fail(StatusNotAReparsePoint)
	}
	target, err := fs.ReadLink(o.tree.fsys, o.path)
	if err != nil {
		return fail(statusFor(err, StatusFileClosed))
	}
	sub, printName, flags := linkTarget(o.tree, target)
	out := reparseBuffer(sub, printName, flags)
	status = 0
	switch {
	case maxOut < 8:
		// [MS-FSCC] 2.3.28: too small for the REPARSE_DATA_BUFFER header;
		// [MS-SMB2] 2.2.2.2: ErrorData is the required length.
		return result{status: StatusBufferTooSmall, errData: le.AppendUint32(nil, len32(len(out)))}
	case uint32(len(out)) > maxOut: //nolint:gosec // reparse buffers are small
		out, status = out[:maxOut], StatusBufferOverflow
	}
	b := make([]byte, 48, 48+len(out))
	le.PutUint16(b[0:], 49)
	le.PutUint32(b[4:], ctl)
	copy(b[8:24], fid[:])
	le.PutUint32(b[24:], headerSize+48) // InputOffset; InputCount 0
	le.PutUint32(b[32:], headerSize+48) // OutputOffset
	le.PutUint32(b[36:], len32(len(out)))
	return result{status: status, body: append(b, out...)}
}
