package fs_test

import (
	"context"
	"errors"
	"net"
	gohttp "net/http"
	"net/http/httptest"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/nfs"
	"github.com/BeatGlow/fs/sftp"
	"github.com/BeatGlow/fs/smb"
	"github.com/BeatGlow/fs/webdav"
)

// TestSharedErrors checks that the shared errors match fs.ErrInvalid and
// that each protocol's ErrChanged wraps the shared one, so a caller can test
// for a changed file without knowing the protocol.
func TestSharedErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"ErrChanged is ErrInvalid", fs.ErrChanged, fs.ErrInvalid},
		{"ErrFileTooLarge is ErrInvalid", fs.ErrFileTooLarge, fs.ErrInvalid},
		{"http.ErrChanged", http.ErrChanged, fs.ErrChanged},
		{"sftp.ErrChanged", sftp.ErrChanged, fs.ErrChanged},
		{"smb.ErrChanged", smb.ErrChanged, fs.ErrChanged},
		{"webdav.ErrChanged", webdav.ErrChanged, fs.ErrChanged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !errors.Is(tt.err, tt.want) {
				t.Errorf("errors.Is(%v, %v) = false, want true", tt.err, tt.want)
			}
		})
	}
}

// statusPathNotCovered is STATUS_PATH_NOT_COVERED (MS-ERREF 2.3), what an SMB
// server answers for a path that crosses a DFS link.
const statusPathNotCovered = 0xC0000257

// TestClassifyProtocolErrors maps each package's own errors to its class.
// The protocol packages' tests produce the same errors from fake servers;
// this table pins the mapping in one place, the way an application that
// imports only package fs sees it.
func TestClassifyProtocolErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want fs.Class
	}{
		{"smb wrong password", smb.ErrAuth, fs.ClassAuth},
		{"smb unsigned session", smb.ErrUnsigned, fs.ClassAuth},
		{"smb relogin limit", smb.ErrReloginLimit, fs.ClassAuth},
		{"smb server changed", smb.ErrServerChanged, fs.ClassServerChanged},
		{"smb connection lost", smb.ErrConnLost, fs.ClassUnreachable},
		{"smb DFS link", &fs.PathError{Op: "stat", Path: "dfs", Err: &smb.Error{Op: "CREATE", Status: statusPathNotCovered}}, fs.ClassUnsupported},
		{"smb changed file", smb.ErrChanged, fs.ClassOther},
		{"sftp wrong password", sftp.ErrAuth, fs.ClassAuth},
		{"sftp host key", sftp.ErrHostKey, fs.ClassTrust},
		{"sftp unknown host key", &sftp.HostKeyError{Host: "nas:22", KeyType: "ssh-ed25519"}, fs.ClassTrust},
		{"sftp changed host key", &sftp.HostKeyError{Host: "nas:22", Changed: true}, fs.ClassTrust},
		{"ftp wrong password", ftp.ErrAuth, fs.ClassAuth},
		{"http 401", &http.Error{Method: "GET", Status: gohttp.StatusUnauthorized}, fs.ClassAuth},
		{"http 403", &http.Error{Method: "GET", Status: gohttp.StatusForbidden}, fs.ClassPermission},
		{"http 404", &http.Error{Method: "GET", Status: gohttp.StatusNotFound}, fs.ClassNotFound},
		{"webdav 401", &webdav.Error{Op: "PROPFIND", Status: gohttp.StatusUnauthorized}, fs.ClassAuth},
		{"webdav 405", &webdav.Error{Op: "PROPFIND", Status: gohttp.StatusMethodNotAllowed}, fs.ClassUnsupported},
		{"nfs insecure port", nfs.ErrInsecurePort, fs.ClassPermission},
		{"dns failure", &net.DNSError{Err: "no such host", Name: "nas.invalid", IsNotFound: true}, fs.ClassUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := fs.Classify(tt.err); got != tt.want {
				t.Errorf("Classify(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// TestClassifyNetworkErrors classifies errors from real connections: a
// refused connection and an untrusted TLS certificate, through fs.Open.
func TestClassifyNetworkErrors(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	tlsSrv := httptest.NewTLSServer(gohttp.HandlerFunc(func(w gohttp.ResponseWriter, _ *gohttp.Request) {
		_, _ = w.Write([]byte("x"))
	}))
	t.Cleanup(tlsSrv.Close)

	tests := []struct {
		name string
		url  string
		want fs.Class
	}{
		{"connection refused", "http://" + closed + "/f", fs.ClassUnreachable},
		{"untrusted certificate", tlsSrv.URL + "/f", fs.ClassTrust},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			err := dialAndStat(ctx, tt.url)
			if got := fs.Classify(err); got != tt.want {
				t.Errorf("Classify(%v) = %v, want %v", err, got, tt.want)
			}
		})
	}
}

// dialAndStat opens rawURL with package http and stats its root, returning the
// first error.
func dialAndStat(ctx context.Context, rawURL string) error {
	fsys, err := http.Dial(ctx, rawURL)
	if err != nil {
		return err
	}
	_, err = fsys.StatContext(ctx, ".")
	return errors.Join(err, fsys.Close())
}
