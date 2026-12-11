package nfs3

import (
	"fmt"

	"github.com/BeatGlow/fs/internal/xdr"
)

// DirEntry is one entry of a READDIR or READDIRPLUS reply.
type DirEntry struct {
	FileID uint64
	Name   string
	Cookie uint64

	// Attr and Handle come from READDIRPLUS. Each is nil when the server
	// sent none, which it may do for any entry.
	Attr   *Fattr3
	Handle []byte
}

// DirPage is one page of a directory listing: the successful result of
// [Readdir] and [Readdirplus]. It also builds a server's reply with
// [DirPage.ReaddirRes] and [DirPage.ReaddirplusRes].
type DirPage struct {
	DirAttr *Fattr3 // attributes of the directory; nil when the server sent none
	Verf    [NFS3_COOKIEVERFSIZE]byte
	Entries []DirEntry
	EOF     bool // the last entry is the end of the directory
}

// ReaddirRes returns the READDIR3res that sends p, ignoring the attributes
// and handles of its entries.
func (p *DirPage) ReaddirRes() *READDIR3res {
	var head *Entry3
	for i := len(p.Entries) - 1; i >= 0; i-- {
		e := &p.Entries[i]
		head = &Entry3{Fileid: Fileid3(e.FileID), Name: Filename3(e.Name), Cookie: Cookie3(e.Cookie), Nextentry: head}
	}
	return &READDIR3res{Status: NFS3_OK, Resok: &READDIR3resok{
		DirAttributes: PostAttr(p.DirAttr),
		Cookieverf:    p.Verf,
		Reply:         Dirlist3{Entries: head, Eof: p.EOF},
	}}
}

// ReaddirplusRes returns the READDIRPLUS3res that sends p.
func (p *DirPage) ReaddirplusRes() *READDIRPLUS3res {
	var head *Entryplus3
	for i := len(p.Entries) - 1; i >= 0; i-- {
		e := &p.Entries[i]
		next := &Entryplus3{
			Fileid:         Fileid3(e.FileID),
			Name:           Filename3(e.Name),
			Cookie:         Cookie3(e.Cookie),
			NameAttributes: PostAttr(e.Attr),
			Nextentry:      head,
		}
		if e.Handle != nil {
			next.NameHandle = PostOpFh3{HandleFollows: true, Handle: &NfsFh3{Data: e.Handle}}
		}
		head = next
	}
	return &READDIRPLUS3res{Status: NFS3_OK, Resok: &READDIRPLUS3resok{
		DirAttributes: PostAttr(p.DirAttr),
		Cookieverf:    p.Verf,
		Reply:         Dirlistplus3{Entries: head, Eof: p.EOF},
	}}
}

// dirReply decodes READDIR3res and READDIRPLUS3res. The generated decoders
// take every entry the server sends, with names up to the decoder's opaque
// limit. This one stops at [MaxDirEntries] entries, names over [MaxNameLen]
// bytes and a reply (from the verifier on) over [dirSlack] of limit bytes.
type dirReply struct {
	plus  bool
	limit uint32 // count of READDIR, maxcount of READDIRPLUS

	status Nfsstat3
	page   DirPage
}

// UnmarshalXDR implements [xdr.Unmarshaler]. Its layout is that of
// READDIR3res.UnmarshalXDR and READDIRPLUS3res.UnmarshalXDR.
func (r *dirReply) UnmarshalXDR(d *xdr.Decoder) error {
	*r = dirReply{plus: r.plus, limit: r.limit}
	name := "READDIR3res"
	if r.plus {
		name = "READDIRPLUS3res"
	}
	var attr PostOpAttr
	if err := decodeStatusAttr(d, name, &r.status, &attr); err != nil || r.status != NFS3_OK {
		return err
	}
	r.page.DirAttr = attr.attr()
	start := d.Offset()
	var verf Cookieverf3
	if err := verf.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("%s.Cookieverf: %w", name, err)
	}
	r.page.Verf = verf
	for {
		more, err := d.Bool()
		if err != nil {
			return fmt.Errorf("%s.Entries: %w", name, err)
		}
		if !more {
			break
		}
		if len(r.page.Entries) >= MaxDirEntries {
			return fmt.Errorf("%w: %s has more than %d entries", ErrBadReply, name, MaxDirEntries)
		}
		e, err := r.entry(d)
		if err != nil {
			return fmt.Errorf("%s.Entries[%d]: %w", name, len(r.page.Entries), err)
		}
		r.page.Entries = append(r.page.Entries, e)
		if used := d.Offset() - start; int64(used) > dirSlack(r.limit) {
			return fmt.Errorf("%w: %s has %d bytes of entries for a count of %d", ErrBadReply, name, used, r.limit)
		}
	}
	var err error
	if r.page.EOF, err = d.Bool(); err != nil {
		return fmt.Errorf("%s.Eof: %w", name, err)
	}
	if used := d.Offset() - start; int64(used) > dirSlack(r.limit) {
		return fmt.Errorf("%w: %s has %d bytes for a count of %d", ErrBadReply, name, used, r.limit)
	}
	return nil
}

// dirSlack is how many bytes from the verifier on a reply may use for a
// count of limit. RFC 1813 makes count an upper bound on the whole
// READDIR3resok, but servers differ in what they count (some leave out the
// verifier or the attributes), so twice the count plus a page is accepted.
// The record size limit and [MaxDirEntries] bound the memory either way.
func dirSlack(limit uint32) int64 { return 2*int64(limit) + 4096 }

// entry decodes one entry3 or entryplus3, without the "next" flag.
func (r *dirReply) entry(d *xdr.Decoder) (DirEntry, error) {
	var e DirEntry
	var err error
	if e.FileID, err = d.Uint64(); err != nil {
		return e, fmt.Errorf("fileid: %w", err)
	}
	// A bound of 0 would mean "unbounded", but MaxNameLen is not 0.
	if e.Name, err = d.String(MaxNameLen); err != nil {
		return e, fmt.Errorf("name: %w", err)
	}
	if e.Cookie, err = d.Uint64(); err != nil {
		return e, fmt.Errorf("cookie: %w", err)
	}
	if !r.plus {
		return e, nil
	}
	var attr PostOpAttr
	if err := attr.UnmarshalXDR(d); err != nil {
		return e, fmt.Errorf("name_attributes: %w", err)
	}
	e.Attr = attr.attr()
	var fh PostOpFh3
	if err := fh.UnmarshalXDR(d); err != nil {
		return e, fmt.Errorf("name_handle: %w", err)
	}
	if fh.HandleFollows {
		if len(fh.Handle.Data) == 0 {
			return e, fmt.Errorf("%w: empty file handle", ErrBadReply)
		}
		e.Handle = fh.Handle.Data
	}
	return e, nil
}
