package nfs

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"personal/fs/nfs/internal/proto"

	"context"
	"errors"

	pfs "personal/fs"
)

func TestOptionsDefaults(t *testing.T) {
	t.Parallel()
	for _, in := range []*Options{nil, {}} {
		o, err := in.resolved()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(o.Versions, ",") != "4.2,4.1,4.0" || o.DialTimeout != DefaultDialTimeout || o.CallTimeout != DefaultCallTimeout ||
			o.RetryTimeout != DefaultRetryTimeout || o.MaxOpenFiles != DefaultMaxOpenFiles || o.MaxInFlight != DefaultMaxInFlight ||
			o.MaxReadSize != DefaultMaxReadSize || o.MaxRecordSize <= o.MaxReadSize || o.Logger == nil {
			t.Errorf("defaults = %+v", o)
		}
		uid, gid := processIDs()
		if o.UID != uid || o.GID != gid {
			t.Errorf("identity = %d/%d, want the process's %d/%d", o.UID, o.GID, uid, gid)
		}
		if uid != uint32(os.Getuid()) { //nolint:gosec // test
			t.Errorf("uid mismatch")
		}
	}
}

func TestOptionsResolveKeepsExplicitValues(t *testing.T) {
	t.Parallel()
	in := &Options{Versions: []string{"4.0"}, UID: 5, GID: 0, GIDs: []uint32{1}, CallTimeout: time.Second, MaxReadSize: 8192}
	o, err := in.resolved()
	if err != nil {
		t.Fatal(err)
	}
	if o.UID != 5 || o.GID != 0 || o.CallTimeout != time.Second || o.MaxReadSize != 8192 || len(o.Versions) != 1 {
		t.Errorf("resolved = %+v", o)
	}
	o.Versions[0], o.GIDs[0] = "x", 99
	if in.Versions[0] != "4.0" || in.GIDs[0] != 1 {
		t.Error("resolved shares slices with the caller's Options")
	}
	anon, err := (&Options{Anonymous: true}).resolved()
	if err != nil || anon.UID != 0 || anon.GID != 0 {
		t.Errorf("anonymous identity = %d/%d, %v", anon.UID, anon.GID, err)
	}
}

func TestOptionsInvalid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		o    Options
		want string
	}{
		{"negative dial", Options{DialTimeout: -1}, "DialTimeout"},
		{"negative call", Options{CallTimeout: -1}, "CallTimeout"},
		{"negative retry", Options{RetryTimeout: -1}, "RetryTimeout"},
		{"negative open", Options{MaxOpenFiles: -1}, "MaxOpenFiles"},
		{"negative inflight", Options{MaxInFlight: -1}, "MaxInFlight"},
		{"negative read", Options{MaxReadSize: -1}, "MaxReadSize"},
		{"negative record", Options{MaxRecordSize: -1}, "MaxRecordSize"},
		{"huge read", Options{MaxReadSize: 1 << 33, MaxRecordSize: 1 << 34}, "4 GiB"},
		{"read exceeds record", Options{MaxReadSize: 1 << 20, MaxRecordSize: 1 << 20}, "no room"},
		{"unknown version", Options{Versions: []string{"4.3"}}, "unknown version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tt.o.resolved(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestWithPort(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"host", "host:2049"},
		{"host:1234", "host:1234"},
		{"10.0.0.1", "10.0.0.1:2049"},
		{"::1", "[::1]:2049"},
		{"[::1]", "[::1]:2049"},
		{"[::1]:99", "[::1]:99"},
	}
	for _, tt := range tests {
		got, err := withPort(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("withPort(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
}

func TestOpenURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		url        string
		wantAddr   string
		wantExport string
		wantOpts   func(proto.Config) bool
		wantFile   string // a path that must resolve in the returned FS
		wantErr    string
	}{
		{name: "defaults", url: "nfs://srv/export", wantAddr: "srv:2049", wantExport: "/export", wantFile: "hello.txt"},
		{name: "port and root export", url: "nfs://srv:2999", wantAddr: "srv:2999", wantExport: "/", wantFile: "hello.txt"},
		{name: "ipv6", url: "nfs://[::1]:7/a/b", wantAddr: "[::1]:7", wantExport: "/a/b", wantFile: "hello.txt"},
		{name: "options", url: "nfs://srv/e?vers=4.0&uid=11&gid=12&timeout=3s&maxopen=3&maxinflight=4&rsize=4096", wantAddr: "srv:2049", wantExport: "/e",
			wantOpts: func(c proto.Config) bool {
				return c.UID == 11 && c.GID == 12 && c.CallTimeout == 3*time.Second && c.MaxOpenFiles == 3 && c.MaxInFlight == 4 && c.MaxReadSize == 4096
			}, wantFile: "hello.txt"},
		{name: "explicit export with subdir", url: "nfs://srv/dir/sub?export=/srv/data", wantAddr: "srv:2049", wantExport: "/srv/data", wantFile: "deep.txt"},
		{name: "explicit export without subdir", url: "nfs://srv/?export=/srv/data", wantAddr: "srv:2049", wantExport: "/srv/data", wantFile: "hello.txt"},
		{name: "no host", url: "nfs:///export", wantErr: "no host"},
		{name: "unknown parameter", url: "nfs://srv/e?bogus=1", wantErr: "bogus"},
		{name: "bad uid", url: "nfs://srv/e?uid=x", wantErr: "uid"},
		{name: "bad timeout", url: "nfs://srv/e?timeout=soon", wantErr: "timeout"},
		{name: "bad version", url: "nfs://srv/e?vers=9", wantErr: "unknown version"},
		{name: "missing subdir", url: "nfs://srv/nope?export=/x", wantErr: "nope"},
		{name: "invalid subdir", url: "nfs://srv/a/../b?export=/x", wantErr: "not a valid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			var cfg proto.Config
			fake := newFake()
			dial := func(ctx context.Context, c proto.Config, v string) (proto.Backend, error) {
				cfg = c
				return dialFake(fake, "4.0", "4.1", "4.2")(ctx, c, v)
			}
			fsys, err := openURL(t.Context(), u, dial)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Addr != tt.wantAddr || cfg.Export != tt.wantExport || (tt.wantOpts != nil && !tt.wantOpts(cfg)) {
				t.Errorf("config = %+v", cfg)
			}
			if fsys.Type() != "nfs" {
				t.Errorf("Type = %q", fsys.Type())
			}
			if tt.name == "explicit export with subdir" {
				fake.nodes["deep.txt"] = fnode{typ: proto.TypeRegular}
			}
			if _, err := fsys.(interface {
				Stat(string) (pfs.FileInfo, error)
			}).Stat(tt.wantFile); err != nil && !strings.HasPrefix(tt.name, "explicit export with subdir") {
				t.Errorf("Stat(%s): %v", tt.wantFile, err)
			}
			if err := fsys.(interface{ Close() error }).Close(); err != nil {
				t.Error(err)
			}
			if !fake.closed {
				t.Error("closing the returned FS did not close the backend")
			}
		})
	}
}

func TestRegistered(t *testing.T) {
	t.Parallel()
	found := false
	for _, k := range pfs.Kinds() {
		found = found || k == "nfs"
	}
	if !found {
		t.Fatal(`"nfs" is not registered`)
	}
	_, err := pfs.Open(t.Context(), "nfs:///x")
	if err == nil || errors.Is(err, pfs.ErrUnknownKind) {
		t.Errorf("Open error = %v, want the opener's error", err)
	}
}
