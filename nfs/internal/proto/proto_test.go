package proto_test

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/beatglow/fs/nfs/internal/proto"
)

func TestStatusErrorIs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status uint32
		want   error
	}{
		{"noent", proto.StatusNoEnt, fs.ErrNotExist},
		{"stale", proto.StatusStale, fs.ErrNotExist},
		{"perm", proto.StatusPerm, fs.ErrPermission},
		{"access", proto.StatusAccess, fs.ErrPermission},
		{"inval", proto.StatusInval, fs.ErrInvalid},
		{"badhandle", proto.StatusBadHandle, fs.ErrInvalid},
		{"nametoolong", proto.StatusNameTooLong, fs.ErrInvalid},
		{"exist", proto.StatusExist, fs.ErrExist},
	}
	all := []error{fs.ErrNotExist, fs.ErrPermission, fs.ErrInvalid, fs.ErrExist}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := error(&proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: tt.status})
			for _, s := range all {
				if got := errors.Is(err, s); got != errors.Is(tt.want, s) {
					t.Errorf("errors.Is(%v, %v) = %v", err, s, got)
				}
			}
		})
	}
}

func TestStatusErrorUnmapped(t *testing.T) {
	t.Parallel()
	err := &proto.StatusError{Version: "4.0", Op: "READ", Status: 5}
	for _, s := range []error{fs.ErrNotExist, fs.ErrPermission, fs.ErrInvalid, fs.ErrExist} {
		if errors.Is(err, s) {
			t.Errorf("status 5 matches %v", s)
		}
	}
}

func TestStatusErrorMessage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  proto.StatusError
		want string
	}{
		{"numeric", proto.StatusError{Version: "4.0", Op: "READ", Status: 5}, "nfs 4.0 READ: status 5"},
		{"text and name", proto.StatusError{Version: "4.1", Op: "LOOKUP", Status: 2, Text: "NFS4ERR_NOENT", Name: "x"}, `nfs 4.1 LOOKUP: NFS4ERR_NOENT ("x")`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.err.Error(); !strings.Contains(got, tt.want) {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
