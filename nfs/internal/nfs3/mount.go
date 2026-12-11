package nfs3

import (
	"context"
	"fmt"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
)

// The functions in this file call procedures of MOUNT_PROGRAM version 3
// (RFC 1813 appendix I). The [sunrpc.Client] must be configured with Prog
// MOUNT_PROGRAM and Vers MOUNT_V3.

// MountNull calls MOUNTPROC3_NULL.
func MountNull(ctx context.Context, c *sunrpc.Client) error {
	return c.Call(ctx, MOUNTPROC3_NULL, nil, nil)
}

// MountResult is the successful result of [Mnt].
type MountResult struct {
	Handle      []byte  // the root file handle, 1 to [MaxHandle] bytes
	AuthFlavors []int32 // flavors the server accepts for this export, at most [MaxAuthFlavors]
}

// Mnt calls MOUNTPROC3_MNT (RFC 1813 appendix I, section 5.2.1) and returns
// the root handle of the export at path. A refusal is a [*MountError].
func Mnt(ctx context.Context, c *sunrpc.Client, path string) (*MountResult, error) {
	arg := Dirpath(path)
	var reply mntReply
	if err := c.Call(ctx, MOUNTPROC3_MNT, &arg, &reply); err != nil {
		return nil, err
	}
	if reply.status != MNT3_OK {
		return nil, &MountError{Op: "MNT", Status: reply.status}
	}
	return &reply.MountResult, nil
}

// Umnt calls MOUNTPROC3_UMNT, which tells the server that the client no
// longer uses the export at path.
func Umnt(ctx context.Context, c *sunrpc.Client, path string) error {
	arg := Dirpath(path)
	return c.Call(ctx, MOUNTPROC3_UMNT, &arg, nil)
}

// Export is one entry of the server's export list.
type Export struct {
	Dir    string   // the exported path, at most MNTPATHLEN bytes
	Groups []string // the client groups allowed; empty means everyone
}

// ExportList calls MOUNTPROC3_EXPORT (RFC 1813 appendix I, section 5.2.5).
// The reply holds at most [MaxExports] exports with at most
// [MaxExportGroups] groups each and [MaxTotalGroups] groups in all.
func ExportList(ctx context.Context, c *sunrpc.Client) ([]Export, error) {
	var reply exportReply
	if err := c.Call(ctx, MOUNTPROC3_EXPORT, nil, &reply); err != nil {
		return nil, err
	}
	return reply.exports, nil
}

// MntRes returns the MNT reply that grants the root handle h with the given
// authentication flavors. It builds server replies; a refusal is
// Mountres3{FhsStatus: status} with no Mountinfo.
func MntRes(h []byte, flavors []int32) *Mountres3 {
	return &Mountres3{FhsStatus: MNT3_OK, Mountinfo: &Mountres3Ok{Fhandle: h, AuthFlavors: flavors}}
}

// ExportRes returns the EXPORT reply that lists exports. It builds server
// replies.
func ExportRes(exports []Export) *Export3res {
	var head *Exportnode
	for i := len(exports) - 1; i >= 0; i-- {
		var groups *Groupnode
		for j := len(exports[i].Groups) - 1; j >= 0; j-- {
			groups = &Groupnode{Name: Name(exports[i].Groups[j]), Next: groups}
		}
		head = &Exportnode{Dir: Dirpath(exports[i].Dir), Groups: groups, Next: head}
	}
	return &Export3res{Exports: head}
}

// mntReply decodes mountres3 with the flavor list bounded by
// [MaxAuthFlavors].
type mntReply struct {
	MountResult
	status Mountstat3
}

// UnmarshalXDR implements [xdr.Unmarshaler]. Its layout is that of
// Mountres3.UnmarshalXDR.
func (r *mntReply) UnmarshalXDR(d *xdr.Decoder) error {
	*r = mntReply{}
	if err := r.status.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("mountres3.Status: %w", err)
	}
	if r.status != MNT3_OK {
		return nil
	}
	var fh Fhandle3
	if err := fh.UnmarshalXDR(d); err != nil {
		return fmt.Errorf("mountres3_ok.Fhandle: %w", err)
	}
	if len(fh) == 0 {
		return fmt.Errorf("%w: MNT returned an empty file handle", ErrBadReply)
	}
	r.Handle = fh
	n, err := d.ArrayLen(MaxAuthFlavors)
	if err != nil {
		return fmt.Errorf("mountres3_ok.AuthFlavors: %w", err)
	}
	if n > 0 {
		r.AuthFlavors = make([]int32, n)
	}
	for i := range r.AuthFlavors {
		if r.AuthFlavors[i], err = d.Int32(); err != nil {
			return fmt.Errorf("mountres3_ok.AuthFlavors: %w", err)
		}
	}
	return nil
}

// exportReply decodes the optional exportnode that MOUNTPROC3_EXPORT
// returns, with the counts bounded by [MaxExports], [MaxExportGroups] and
// [MaxTotalGroups].
type exportReply struct {
	exports []Export
}

// UnmarshalXDR implements [xdr.Unmarshaler]. Its layout is that of
// Export3res.UnmarshalXDR.
func (r *exportReply) UnmarshalXDR(d *xdr.Decoder) error {
	*r = exportReply{}
	total := 0
	for {
		more, err := d.Bool()
		if err != nil {
			return fmt.Errorf("exportnode: %w", err)
		}
		if !more {
			return nil
		}
		if len(r.exports) >= MaxExports {
			return fmt.Errorf("%w: EXPORT has more than %d exports", ErrBadReply, MaxExports)
		}
		var ex Export
		var dir Dirpath
		if err := dir.UnmarshalXDR(d); err != nil {
			return fmt.Errorf("exportnode.Dir: %w", err)
		}
		ex.Dir = string(dir)
		for {
			more, err := d.Bool()
			if err != nil {
				return fmt.Errorf("exportnode.Groups: %w", err)
			}
			if !more {
				break
			}
			if len(ex.Groups) >= MaxExportGroups || total >= MaxTotalGroups {
				return fmt.Errorf("%w: EXPORT has too many groups for %q", ErrBadReply, ex.Dir)
			}
			var g Name
			if err := g.UnmarshalXDR(d); err != nil {
				return fmt.Errorf("groupnode.Name: %w", err)
			}
			ex.Groups = append(ex.Groups, string(g))
			total++
		}
		r.exports = append(r.exports, ex)
	}
}
