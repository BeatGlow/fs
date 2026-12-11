package nfs

import (
	"reflect"

	"math"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/urlopt"

	"github.com/BeatGlow/fs/nfs/internal/proto"

	"context"
	"errors"

	"github.com/BeatGlow/fs"
)

func TestOptionsDefaults(t *testing.T) {
	t.Parallel()
	for _, in := range []*Options{nil, {}} {
		o, err := in.resolved()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(o.Versions, ",") != "4.2,4.1,4.0,3" || o.MountPort != 0 || o.DialTimeout != DefaultDialTimeout || o.CallTimeout != DefaultCallTimeout ||
			o.RetryTimeout != DefaultRetryTimeout || o.MaxOpenFiles != DefaultMaxOpenFiles || o.MaxInFlight != DefaultMaxInFlight ||
			o.MaxReadSize != DefaultMaxReadSize || o.MaxRecordSize <= o.MaxReadSize {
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
		{"huge read", Options{MaxReadSize: math.MaxInt / 2, MaxRecordSize: math.MaxInt}, "4 GiB"},
		{"read exceeds record", Options{MaxReadSize: 1 << 20, MaxRecordSize: 1 << 20}, "no room"},
		{"unknown version", Options{Versions: []string{"4.3"}}, "unknown version"},
		{"unknown version 3.0", Options{Versions: []string{"3.0"}}, "unknown version"},
		{"duplicate 3", Options{Versions: []string{"3", "3"}}, "twice"},
		{"negative mount port", Options{MountPort: -1}, "MountPort"},
		{"mount port too large", Options{MountPort: 65536}, "MountPort"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.want == "4 GiB" && strconv.IntSize < 64 {
				t.Skip("int cannot hold sizes over 4 GiB")
			}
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
			if _, err := fsys.Stat(tt.wantFile); err != nil && !strings.HasPrefix(tt.name, "explicit export with subdir") {
				t.Errorf("Stat(%s): %v", tt.wantFile, err)
			}
			if err := fsys.Close(); err != nil {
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
	for _, k := range fs.Kinds() {
		found = found || k == "nfs"
	}
	if !found {
		t.Fatal(`"nfs" is not registered`)
	}
	_, err := fs.Open(t.Context(), "nfs:///x")
	if err == nil || errors.Is(err, fs.ErrUnknownKind) {
		t.Errorf("Open error = %v, want the opener's error", err)
	}
}

func TestOptionsURLRoundTrip(t *testing.T) {
	t.Parallel()
	in := Options{
		Versions:       []string{"4.1", "4.0"},
		UID:            1000,
		GID:            1001,
		GIDs:           []uint32{4, 5},
		Anonymous:      true,
		DialTimeout:    3 * time.Second,
		CallTimeout:    20 * time.Second,
		RetryTimeout:   time.Minute,
		MaxOpenFiles:   7,
		MaxInFlight:    9,
		MaxReadSize:    65536,
		MaxRecordSize:  1 << 20,
		MaxReadFile:    1 << 24,
		ReadAhead:      -1,
		MountPort:      20048,
		PrivilegedPort: true,
	}
	q, err := urlopt.Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"vers", "uid", "gid", "gids", "anonymous", "dialtimeout", "timeout", "retrytimeout", "maxopen", "maxinflight", "rsize", "maxrecord", "maxreadfile", "readahead", "mountport", "privilegedport"} {
		if !q.Has(key) {
			t.Errorf("parameter %q missing from the encoded query %v", key, q)
		}
	}
	var out Options
	if err := urlopt.Decode(&out, q); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip:\n got %+v\nwant %+v", out, in)
	}
	keys, err := urlopt.Keys(&Options{})
	if err != nil || len(keys) != 16 {
		t.Errorf("Options has %d URL parameters (%v), want 16", len(keys), err)
	}
}

func TestOpenURLParameterErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		url  string
		is   error
	}{
		{"unknown", "nfs://srv/e?bogus=1", urlopt.ErrUnknown},
		{"misspelt", "nfs://srv/e?version=4.0", urlopt.ErrUnknown},
		{"repeated uid", "nfs://srv/e?uid=1&uid=2", urlopt.ErrRepeated},
		{"repeated timeout", "nfs://srv/e?timeout=1s&timeout=2s", urlopt.ErrRepeated},
		{"repeated export", "nfs://srv/e?export=/a&export=/b", urlopt.ErrRepeated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			dialed := false
			_, err = openURL(t.Context(), u, func(context.Context, proto.Config, string) (proto.Backend, error) {
				dialed = true
				return newFake(), nil
			})
			if !errors.Is(err, tt.is) || dialed {
				t.Errorf("error = %v (dialed %v), want %v before dialing", err, dialed, tt.is)
			}
		})
	}
}

func TestOpenURLNewParameters(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("nfs://srv/e?anonymous&gids=1,2&dialtimeout=2s&retrytimeout=7s&maxrecord=2097152&readahead=-1")
	var cfg proto.Config
	fsys, err := openURL(t.Context(), u, func(_ context.Context, c proto.Config, _ string) (proto.Backend, error) {
		cfg = c
		return newFake(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close() //nolint:errcheck // test
	if !cfg.Anonymous || len(cfg.GIDs) != 2 || cfg.DialTimeout != 2*time.Second || cfg.RetryTimeout != 7*time.Second || cfg.MaxRecordSize != 2<<20 {
		t.Errorf("config = %+v", cfg)
	}
}

func TestOpenConfigWithAddress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		url  string
		addr string
		want string
	}{
		{"default port", "nfs://nas.invalid/export", "127.0.0.1", "127.0.0.1:2049"},
		{"url port", "nfs://nas.invalid:3049/export", "127.0.0.1", "127.0.0.1:3049"},
		{"ipv6 zone", "nfs://nas.invalid/export", "fe80::1%en0", "[fe80::1%en0]:2049"},
		{"unset", "nfs://nas.invalid/export", "", "nas.invalid:2049"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			var opts []fs.OpenOption
			if tt.addr != "" {
				opts = append(opts, fs.WithAddress(netip.MustParseAddr(tt.addr)))
			}
			cfg, err := fs.NewOpenConfig("nfs", opts...)
			if err != nil {
				t.Fatal(err)
			}
			var got proto.Config
			fsys, err := openConfig(t.Context(), u, cfg, func(_ context.Context, c proto.Config, _ string) (proto.Backend, error) {
				got = c
				return newFake(), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			if got.Addr != tt.want {
				t.Errorf("dial address = %q, want %q", got.Addr, tt.want)
			}
		})
	}
}

func TestOptionsVersionThreeAndMountPort(t *testing.T) {
	t.Parallel()
	o, err := (&Options{Versions: []string{"3", "4.0"}, MountPort: 65535}).resolved()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(o.Versions, ",") != "3,4.0" || o.MountPort != 65535 {
		t.Errorf("resolved = %v, %d", o.Versions, o.MountPort)
	}
	if got := o.config("h:2049", "/e").MountPort; got != 65535 {
		t.Errorf("config MountPort = %d, want 65535", got)
	}
	if got := (&Options{}).config("h:2049", "/e").MountPort; got != 0 {
		t.Errorf("default config MountPort = %d, want 0", got)
	}
}

func TestOptionsMountPortFromURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		query   string
		want    int
		wantErr bool
	}{
		{"set", "vers=3&mountport=20048", 20048, false},
		{"absent", "vers=3", 0, false},
		{"not a number", "mountport=abc", 0, true},
		{"negative", "mountport=-1", 0, true},
		{"over 65535", "mountport=70000", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q, err := url.ParseQuery(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			var o Options
			if err := urlopt.Decode(&o, q); err != nil {
				if !tt.wantErr {
					t.Fatal(err)
				}
				return
			}
			_, err = o.resolved()
			if (err != nil) != tt.wantErr {
				t.Fatalf("resolved error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && o.MountPort != tt.want {
				t.Errorf("MountPort = %d, want %d", o.MountPort, tt.want)
			}
		})
	}
}
