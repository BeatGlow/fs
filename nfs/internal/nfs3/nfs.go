package nfs3

import (
	"context"
	"fmt"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
)

// The functions in this file call procedures of NFS_PROGRAM version 3. The
// [sunrpc.Client] must be configured with Prog NFS_PROGRAM and Vers NFS_V3.
// A file handle h is the opaque handle from MOUNT, LOOKUP or READDIRPLUS, at
// most [MaxHandle] bytes.
//
// A server failure is an [*Error]. Transport and decoding failures come from
// package sunrpc or package xdr, or are [ErrBadReply].

// attr returns the attributes of p, or nil when the server sent none.
func (p *PostOpAttr) attr() *Fattr3 {
	if p.AttributesFollow {
		return p.Attributes
	}
	return nil
}

// PostAttr returns a post_op_attr that carries a, or none when a is nil.
// It builds server replies.
func PostAttr(a *Fattr3) PostOpAttr {
	return PostOpAttr{AttributesFollow: a != nil, Attributes: a}
}

// Null calls NFSPROC3_NULL, the "are you there" procedure.
func Null(ctx context.Context, c *sunrpc.Client) error {
	return c.Call(ctx, NFSPROC3_NULL, nil, nil)
}

// Getattr calls NFSPROC3_GETATTR (RFC 1813 section 3.3.1).
func Getattr(ctx context.Context, c *sunrpc.Client, h []byte) (*Fattr3, error) {
	args := GETATTR3args{Object: NfsFh3{Data: h}}
	var res GETATTR3res
	if err := c.Call(ctx, NFSPROC3_GETATTR, &args, &res); err != nil {
		return nil, err
	}
	if err := statusErr("GETATTR", res.Status); err != nil {
		return nil, err
	}
	return &res.Resok.Attributes, nil
}

// LookupResult is the successful result of [Lookup].
type LookupResult struct {
	Handle  []byte  // the handle of the named object, 1 to [MaxHandle] bytes
	Attr    *Fattr3 // attributes of the object; nil when the server sent none
	DirAttr *Fattr3 // attributes of the directory; nil when the server sent none
}

// Lookup calls NFSPROC3_LOOKUP (RFC 1813 section 3.3.3) for one name in the
// directory dir. name must pass [ValidName].
func Lookup(ctx context.Context, c *sunrpc.Client, dir []byte, name string) (*LookupResult, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	args := LOOKUP3args{What: Diropargs3{Dir: NfsFh3{Data: dir}, Name: Filename3(name)}}
	var res LOOKUP3res
	if err := c.Call(ctx, NFSPROC3_LOOKUP, &args, &res); err != nil {
		return nil, err
	}
	if err := statusErr("LOOKUP", res.Status); err != nil {
		return nil, err
	}
	ok := res.Resok
	if len(ok.Object.Data) == 0 {
		return nil, fmt.Errorf("%w: LOOKUP returned an empty file handle", ErrBadReply)
	}
	return &LookupResult{Handle: ok.Object.Data, Attr: ok.ObjAttributes.attr(), DirAttr: ok.DirAttributes.attr()}, nil
}

// Access calls NFSPROC3_ACCESS (RFC 1813 section 3.3.4) and returns the
// subset of the ACCESS3_* bits in mask that the server granted.
func Access(ctx context.Context, c *sunrpc.Client, h []byte, mask uint32) (uint32, error) {
	args := ACCESS3args{Object: NfsFh3{Data: h}, Access: Uint32(mask)}
	var res ACCESS3res
	if err := c.Call(ctx, NFSPROC3_ACCESS, &args, &res); err != nil {
		return 0, err
	}
	if err := statusErr("ACCESS", res.Status); err != nil {
		return 0, err
	}
	return uint32(res.Resok.Access), nil
}

// Readlink calls NFSPROC3_READLINK (RFC 1813 section 3.3.5) and returns the
// target of the symbolic link h, which is 1 to [MaxLinkLen] bytes.
func Readlink(ctx context.Context, c *sunrpc.Client, h []byte) (string, error) {
	args := READLINK3args{Symlink: NfsFh3{Data: h}}
	reply := readlinkReply{}
	if err := c.Call(ctx, NFSPROC3_READLINK, &args, &reply); err != nil {
		return "", err
	}
	if err := statusErr("READLINK", reply.status); err != nil {
		return "", err
	}
	return reply.target, nil
}

// ReadResult is the successful result of [Read].
type ReadResult struct {
	Data []byte  // at most the count asked for; it may alias the reply buffer
	EOF  bool    // the read reached the end of the file
	Attr *Fattr3 // attributes of the file; nil when the server sent none
}

// Read calls NFSPROC3_READ (RFC 1813 section 3.3.6) for up to count bytes at
// offset. The reply carries at most count bytes of data, and its count field
// matches the data.
func Read(ctx context.Context, c *sunrpc.Client, h []byte, offset uint64, count uint32) (*ReadResult, error) {
	args := READ3args{File: NfsFh3{Data: h}, Offset: Offset3(offset), Count: Count3(count)}
	reply := readReply{want: count}
	if err := c.Call(ctx, NFSPROC3_READ, &args, &reply); err != nil {
		return nil, err
	}
	if err := statusErr("READ", reply.status); err != nil {
		return nil, err
	}
	return &ReadResult{Data: reply.data, EOF: reply.eof, Attr: reply.attr.attr()}, nil
}

// Readdir calls NFSPROC3_READDIR (RFC 1813 section 3.3.16). cookie and verf
// are zero for the first call and the last entry's cookie and the page's
// verifier afterwards. count bounds the size of the reply in bytes; a larger
// reply is [ErrBadReply]. The entries carry no attributes or handles.
func Readdir(ctx context.Context, c *sunrpc.Client, h []byte, cookie uint64, verf [NFS3_COOKIEVERFSIZE]byte, count uint32) (*DirPage, error) {
	args := READDIR3args{Dir: NfsFh3{Data: h}, Cookie: Cookie3(cookie), Cookieverf: verf, Count: Count3(count)}
	reply := dirReply{limit: count}
	if err := c.Call(ctx, NFSPROC3_READDIR, &args, &reply); err != nil {
		return nil, err
	}
	if err := statusErr("READDIR", reply.status); err != nil {
		return nil, err
	}
	return &reply.page, nil
}

// Readdirplus calls NFSPROC3_READDIRPLUS (RFC 1813 section 3.3.17). The
// arguments are those of [Readdir], except that dircount bounds the
// directory information (names, cookies and file IDs) and maxcount the size
// of the whole reply. A reply larger than maxcount is [ErrBadReply]. Each
// entry carries attributes and a handle when the server sent them.
func Readdirplus(ctx context.Context, c *sunrpc.Client, h []byte, cookie uint64, verf [NFS3_COOKIEVERFSIZE]byte, dircount, maxcount uint32) (*DirPage, error) {
	args := READDIRPLUS3args{Dir: NfsFh3{Data: h}, Cookie: Cookie3(cookie), Cookieverf: verf, Dircount: Count3(dircount), Maxcount: Count3(maxcount)}
	reply := dirReply{plus: true, limit: maxcount}
	if err := c.Call(ctx, NFSPROC3_READDIRPLUS, &args, &reply); err != nil {
		return nil, err
	}
	if err := statusErr("READDIRPLUS", reply.status); err != nil {
		return nil, err
	}
	return &reply.page, nil
}

// Fsstat calls NFSPROC3_FSSTAT (RFC 1813 section 3.3.18).
func Fsstat(ctx context.Context, c *sunrpc.Client, h []byte) (*FSSTAT3resok, error) {
	args := FSSTAT3args{Fsroot: NfsFh3{Data: h}}
	var res FSSTAT3res
	if err := c.Call(ctx, NFSPROC3_FSSTAT, &args, &res); err != nil {
		return nil, err
	}
	if err := statusErr("FSSTAT", res.Status); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Fsinfo calls NFSPROC3_FSINFO (RFC 1813 section 3.3.19).
func Fsinfo(ctx context.Context, c *sunrpc.Client, h []byte) (*FSINFO3resok, error) {
	args := FSINFO3args{Fsroot: NfsFh3{Data: h}}
	var res FSINFO3res
	if err := c.Call(ctx, NFSPROC3_FSINFO, &args, &res); err != nil {
		return nil, err
	}
	if err := statusErr("FSINFO", res.Status); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// Pathconf calls NFSPROC3_PATHCONF (RFC 1813 section 3.3.20).
func Pathconf(ctx context.Context, c *sunrpc.Client, h []byte) (*PATHCONF3resok, error) {
	args := PATHCONF3args{Object: NfsFh3{Data: h}}
	var res PATHCONF3res
	if err := c.Call(ctx, NFSPROC3_PATHCONF, &args, &res); err != nil {
		return nil, err
	}
	if err := statusErr("PATHCONF", res.Status); err != nil {
		return nil, err
	}
	return res.Resok, nil
}

// readReply decodes READ3res with the data bounded by the count asked for.
// The generated decoder accepts data up to the decoder's opaque limit.
type readReply struct {
	want   uint32 // count from the request
	status Nfsstat3
	attr   PostOpAttr
	data   []byte
	eof    bool
}

// UnmarshalXDR implements [xdr.Unmarshaler]. Its layout is that of
// READ3res.UnmarshalXDR; both arms start with the file's post_op_attr.
func (r *readReply) UnmarshalXDR(d *xdr.Decoder) error {
	*r = readReply{want: r.want}
	if err := decodeStatusAttr(d, "READ3res", &r.status, &r.attr); err != nil || r.status != NFS3_OK {
		return err
	}
	n, err := d.Uint32()
	if err != nil {
		return fmt.Errorf("READ3resok.Count: %w", err)
	}
	if r.eof, err = d.Bool(); err != nil {
		return fmt.Errorf("READ3resok.Eof: %w", err)
	}
	// A bound of 0 means "no bound" to the decoder, so ask for 1 byte and
	// compare with want afterwards.
	if r.data, err = d.Opaque(max(int(r.want), 1)); err != nil {
		return fmt.Errorf("READ3resok.Data: %w", err)
	}
	if uint32(len(r.data)) > r.want || uint32(len(r.data)) != n { //nolint:gosec // the length is at most 1 MiB
		return fmt.Errorf("%w: READ of %d bytes returned %d bytes with count %d", ErrBadReply, r.want, len(r.data), n)
	}
	return nil
}

// decodeStatusAttr decodes the status and the post_op_attr that open both
// arms of READ3res, READLINK3res, READDIR3res and READDIRPLUS3res.
func decodeStatusAttr(d *xdr.Decoder, name string, st *Nfsstat3, attr *PostOpAttr) error {
	if err := st.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("%s.Status: %w", name, err)
	}
	if err := attr.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("%s.Attributes: %w", name, err)
	}
	return nil
}

// readlinkReply decodes READLINK3res with the target bounded by
// [MaxLinkLen].
type readlinkReply struct {
	status Nfsstat3
	attr   PostOpAttr
	target string
}

// UnmarshalXDR implements [xdr.Unmarshaler]. Its layout is that of
// READLINK3res.UnmarshalXDR.
func (r *readlinkReply) UnmarshalXDR(d *xdr.Decoder) error {
	*r = readlinkReply{}
	if err := decodeStatusAttr(d, "READLINK3res", &r.status, &r.attr); err != nil || r.status != NFS3_OK {
		return err
	}
	var err error
	if r.target, err = d.String(MaxLinkLen); err != nil {
		return fmt.Errorf("READLINK3resok.Data: %w", err)
	}
	if r.target == "" {
		return fmt.Errorf("%w: READLINK returned an empty target", ErrBadReply)
	}
	return nil
}
