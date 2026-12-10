package nfs4

import (
	"fmt"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

// benchAttrs is a typical READDIR/GETATTR attribute set.
func benchAttrs(b *testing.B) (Bitmap4, Fattr4) {
	b.Helper()
	bm := MustRequest(FATTR4_TYPE, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_FSID, FATTR4_FILEID,
		FATTR4_MODE, FATTR4_NUMLINKS, FATTR4_OWNER, FATTR4_OWNER_GROUP,
		FATTR4_TIME_ACCESS, FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY, FATTR4_MOUNTED_ON_FILEID)
	a := fullAttrs()
	a.Mask = bm
	f, err := EncodeAttrs(a)
	if err != nil {
		b.Fatal(err)
	}
	return bm, f
}

func benchMarshal(b *testing.B, m xdr.Marshaler) []byte {
	b.Helper()
	e := xdr.NewEncoder(nil)
	if err := m.MarshalXDR(e); err != nil {
		b.Fatal(err)
	}
	return e.Bytes()
}

func BenchmarkEncodeAttrs(b *testing.B) {
	bm := MustRequest(FATTR4_TYPE, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_FSID, FATTR4_FILEID,
		FATTR4_MODE, FATTR4_NUMLINKS, FATTR4_OWNER, FATTR4_OWNER_GROUP,
		FATTR4_TIME_ACCESS, FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY, FATTR4_MOUNTED_ON_FILEID)
	a := fullAttrs()
	a.Mask = bm
	b.ReportAllocs()
	for b.Loop() {
		if _, err := EncodeAttrs(a); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeAttrs(b *testing.B) {
	_, f := benchAttrs(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeAttrs(&f); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRequest(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Request(FATTR4_TYPE, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_MODE, FATTR4_TIME_MODIFY); err != nil {
			b.Fatal(err)
		}
	}
}

// readReply returns a COMPOUND4res for PUTFH, READ of n bytes.
func readReply(n int) COMPOUND4res {
	return COMPOUND4res{
		Status: NFS4_OK,
		Resarray: []NfsResop4{
			{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}},
			{Resop: OP_READ, Opread: &READ4res{Status: NFS4_OK, Resok4: &READ4resok{Eof: true, Data: make([]byte, n)}}},
		},
	}
}

func BenchmarkReadReply(b *testing.B) {
	const n = 1 << 20
	res := readReply(n)
	b.Run("encode", func(b *testing.B) {
		e := xdr.NewEncoder(make([]byte, 0, n+256))
		b.SetBytes(n)
		b.ReportAllocs()
		for b.Loop() {
			e.Reset()
			if err := res.MarshalXDR(e); err != nil {
				b.Fatal(err)
			}
		}
	})
	buf := benchMarshal(b, &res)
	b.Run("decode", func(b *testing.B) {
		b.SetBytes(n)
		b.ReportAllocs()
		for b.Loop() {
			r := compoundReply{maxOps: 2}
			if err := r.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{})); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// readdirReply returns a COMPOUND4res for PUTFH, READDIR with n entries.
func readdirReply(b *testing.B, n int) COMPOUND4res {
	b.Helper()
	_, f := benchAttrs(b)
	var head *Entry4
	for i := n - 1; i >= 0; i-- {
		head = &Entry4{
			Cookie:    NfsCookie4(i + 1),
			Name:      Component4(fmt.Sprintf("file-%04d.txt", i)),
			Attrs:     f,
			Nextentry: head,
		}
	}
	return COMPOUND4res{
		Status: NFS4_OK,
		Resarray: []NfsResop4{
			{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}},
			{Resop: OP_READDIR, Opreaddir: &READDIR4res{Status: NFS4_OK, Resok4: &READDIR4resok{Reply: Dirlist4{Entries: head, Eof: true}}}},
		},
	}
}

func BenchmarkReaddirReply(b *testing.B) {
	res := readdirReply(b, 100)
	b.Run("encode", func(b *testing.B) {
		e := xdr.NewEncoder(make([]byte, 0, 64<<10))
		b.ReportAllocs()
		for b.Loop() {
			e.Reset()
			if err := res.MarshalXDR(e); err != nil {
				b.Fatal(err)
			}
		}
	})
	buf := benchMarshal(b, &res)
	b.Run("decode", func(b *testing.B) {
		b.SetBytes(int64(len(buf)))
		b.ReportAllocs()
		for b.Loop() {
			r := compoundReply{maxOps: 2}
			if err := r.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{})); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("decode+attrs", func(b *testing.B) {
		b.SetBytes(int64(len(buf)))
		b.ReportAllocs()
		for b.Loop() {
			r := compoundReply{maxOps: 2}
			if err := r.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{})); err != nil {
				b.Fatal(err)
			}
			for e := r.res.Resarray[1].Opreaddir.Resok4.Reply.Entries; e != nil; e = e.Nextentry {
				if _, err := DecodeAttrs(&e.Attrs); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}

func BenchmarkGetattrReply(b *testing.B) {
	_, f := benchAttrs(b)
	res := COMPOUND4res{
		Status: NFS4_OK,
		Resarray: []NfsResop4{
			{Resop: OP_PUTFH, Opputfh: &PUTFH4res{}},
			{Resop: OP_GETATTR, Opgetattr: &GETATTR4res{Status: NFS4_OK, Resok4: &GETATTR4resok{Attributes: f}}},
		},
	}
	b.Run("encode", func(b *testing.B) {
		e := xdr.NewEncoder(make([]byte, 0, 1024))
		b.ReportAllocs()
		for b.Loop() {
			e.Reset()
			if err := res.MarshalXDR(e); err != nil {
				b.Fatal(err)
			}
		}
	})
	buf := benchMarshal(b, &res)
	b.Run("decode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			r := compoundReply{maxOps: 2}
			if err := r.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{})); err != nil {
				b.Fatal(err)
			}
			if _, err := DecodeAttrs(&r.res.Resarray[1].Opgetattr.Resok4.Attributes); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// lookupChain builds PUTROOTFH, LOOKUP x depth, GETFH, GETATTR.
func lookupChain(depth int, bm Bitmap4) *Compound {
	c := &Compound{}
	c.PutRootFH()
	for i := range depth {
		c.Lookup(fmt.Sprintf("dir%d", i))
	}
	return c.GetFH().GetAttr(bm)
}

func BenchmarkCompoundLookupChain(b *testing.B) {
	bm, f := benchAttrs(b)
	const depth = 6
	b.Run("build", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = lookupChain(depth, bm)
		}
	})
	c := lookupChain(depth, bm)
	args := COMPOUND4args{Minorversion: 1, Argarray: c.ops}
	b.Run("encode", func(b *testing.B) {
		e := xdr.NewEncoder(make([]byte, 0, 512))
		b.ReportAllocs()
		for b.Loop() {
			e.Reset()
			if err := args.MarshalXDR(e); err != nil {
				b.Fatal(err)
			}
		}
	})
	res := COMPOUND4res{Status: NFS4_OK}
	res.Resarray = append(res.Resarray, NfsResop4{Resop: OP_PUTROOTFH, Opputrootfh: &PUTROOTFH4res{}})
	for range depth {
		res.Resarray = append(res.Resarray, NfsResop4{Resop: OP_LOOKUP, Oplookup: &LOOKUP4res{}})
	}
	res.Resarray = append(res.Resarray,
		NfsResop4{Resop: OP_GETFH, Opgetfh: &GETFH4res{Status: NFS4_OK, Resok4: &GETFH4resok{Object: NfsFh4(make([]byte, 28))}}},
		NfsResop4{Resop: OP_GETATTR, Opgetattr: &GETATTR4res{Status: NFS4_OK, Resok4: &GETATTR4resok{Attributes: f}}})
	buf := benchMarshal(b, &res)
	b.Run("decode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			r := compoundReply{maxOps: len(res.Resarray)}
			if err := r.UnmarshalXDR(xdr.NewDecoder(buf, xdr.Limits{})); err != nil {
				b.Fatal(err)
			}
		}
	})
}
