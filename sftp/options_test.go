package sftp

import (
	"context"
	"errors"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func TestDecodeURLParameters(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
		want  Options
		err   string
	}{
		{name: "empty"},
		{name: "everything", query: "user=bob&hostkey=strict&dialtimeout=3s&timeout=4s&retrytimeout=5s&keepalive=6s&maxinflight=7&rsize=8192&maxopen=9&readahead=1024&maxreadfile=2048&maxentries=11",
			want: Options{User: "bob", HostKeyPolicy: HostKeyStrict, MaxEntries: 11,
				DialTimeout: 3 * time.Second, CallTimeout: 4 * time.Second, RetryTimeout: 5 * time.Second, KeepAlive: 6 * time.Second,
				MaxInFlight: 7, ReadSize: 8192, MaxOpenFiles: 9, ReadAhead: 1024, MaxReadFile: 2048}},
		{name: "strict", query: "hostkey=strict", want: Options{HostKeyPolicy: HostKeyStrict}},
		{name: "knownhosts is not a URL parameter", query: "knownhosts=/dev/null", err: "knownhosts"},
		{name: "keyfile is not a URL parameter", query: "keyfile=/etc/passwd", err: "keyfile"},
		{name: "insecure is refused", query: "hostkey=insecure", err: "cannot be set from text"},
		{name: "unknown policy", query: "hostkey=lax", err: "unknown host key policy"},
		{name: "agent is not a URL parameter", query: "agent=on", err: "agent"},
		{name: "agentsocket is not a URL parameter", query: "agentsocket=/tmp/x", err: "agentsocket"},
		{name: "unknown parameter", query: "bogus=1", err: "bogus"},
		{name: "repeated parameter", query: "timeout=1s&timeout=2s", err: "timeout"},
		{name: "bad duration", query: "timeout=soon", err: "timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q, err := url.ParseQuery(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			var got Options
			err = urlopt.Decode(&got, q)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func apply(opts ...Option) Options {
	var o Options
	for _, f := range opts {
		f(&o)
	}
	return o
}

func TestWithOptions(t *testing.T) {
	t.Parallel()
	cb := func(string, net.Addr, ssh.PublicKey) error { return nil }
	dl := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	o := apply(
		WithUser("u"), WithIdentity("/k"), WithAgent(), WithHostKeyPolicy(HostKeyAcceptNew),
		WithKnownHosts("/kh"), WithHostKeyCallback(cb), WithDialer(dl),
		WithTimeouts(time.Second, 2*time.Second, 3*time.Second, 4*time.Second), WithConnLimits(5, 6),
		WithReadSize(7), WithReadAhead(8), WithMaxReadFile(9), WithMaxEntries(10),
	)
	if o.User != "u" || !reflect.DeepEqual(o.IdentityFiles, []string{"/k"}) || !o.Agent || o.HostKeyPolicy != HostKeyAcceptNew ||
		!reflect.DeepEqual(o.KnownHosts, []string{"/kh"}) || o.HostKeyCallback == nil || o.Dialer == nil ||
		o.DialTimeout != time.Second || o.CallTimeout != 2*time.Second || o.RetryTimeout != 3*time.Second || o.KeepAlive != 4*time.Second ||
		o.MaxInFlight != 5 || o.MaxOpenFiles != 6 || o.ReadSize != 7 || o.ReadAhead != 8 || o.MaxReadFile != 9 || o.MaxEntries != 10 {
		t.Fatalf("options = %+v", o)
	}
	if got := apply(WithInsecureHostKey()).HostKeyPolicy; got != HostKeyInsecure {
		t.Fatalf("WithInsecureHostKey set %v", got)
	}
	// The slices are copies.
	paths := []string{"/a"}
	o = apply(WithIdentity(paths[0]), WithKnownHosts(paths...))
	paths[0] = "/changed"
	if o.IdentityFiles[0] != "/a" || o.KnownHosts[0] != "/a" {
		t.Fatalf("options alias the caller's slice: %+v", o)
	}
}

func TestGroupedOptionsZeroLeavesUnchanged(t *testing.T) {
	t.Parallel()
	o := apply(
		WithTimeouts(time.Second, 2*time.Second, 3*time.Second, 4*time.Second),
		WithConnLimits(5, 6),
		WithTimeouts(0, 20*time.Second, 0, -1),
		WithConnLimits(50, 0),
	)
	if o.DialTimeout != time.Second || o.CallTimeout != 20*time.Second || o.RetryTimeout != 3*time.Second || o.KeepAlive != -1 {
		t.Errorf("timeouts = %v %v %v %v", o.DialTimeout, o.CallTimeout, o.RetryTimeout, o.KeepAlive)
	}
	if o.MaxInFlight != 50 || o.MaxOpenFiles != 6 {
		t.Errorf("limits = %d %d", o.MaxInFlight, o.MaxOpenFiles)
	}
}

func TestOptionAppliesOnlyToSFTP(t *testing.T) {
	t.Parallel()
	if _, err := fs.NewOpenConfig("sftp", WithAgent()); err != nil {
		t.Fatalf("sftp: %v", err)
	}
	if _, err := fs.NewOpenConfig("nfs", WithAgent()); !errors.Is(err, fs.ErrOptionKind) {
		t.Fatalf("nfs: err = %v, want ErrOptionKind", err)
	}
	var nilOpt Option
	if _, err := fs.NewOpenConfig("nfs", nilOpt); err != nil {
		t.Fatalf("nil option: %v", err)
	}
}

func TestResolvedDefaults(t *testing.T) {
	t.Parallel()
	o := Options{User: "u"}
	r, err := o.resolved()
	if err != nil {
		t.Fatal(err)
	}
	want := Options{User: "u", DialTimeout: DefaultDialTimeout, CallTimeout: DefaultCallTimeout, RetryTimeout: DefaultRetryTimeout,
		KeepAlive: DefaultKeepAlive, MaxInFlight: DefaultMaxInFlight, MaxOpenFiles: DefaultMaxOpenFiles, ReadAhead: DefaultReadAhead,
		MaxReadFile: DefaultMaxReadFile, MaxEntries: DefaultMaxEntries}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("got  %+v\nwant %+v", r, want)
	}
	// Negative retry and keepalive survive: they mean "off".
	o = Options{User: "u", RetryTimeout: -1, KeepAlive: -1, ReadAhead: -1}
	if r, err = o.resolved(); err != nil || r.RetryTimeout != -1 || r.KeepAlive != -1 || r.ReadAhead != -1 {
		t.Fatalf("negative values: %+v, %v", r, err)
	}
	sc := r.sessionConfig("h:22", "h:22")
	if sc.RetryTimeout != 0 || sc.KeepAlive != 0 {
		t.Fatalf("session config keeps negative values: %+v", sc)
	}
}

func TestResolvedErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		o    Options
		want string
	}{
		{"negative dial timeout", Options{User: "u", DialTimeout: -1}, "DialTimeout"},
		{"negative call timeout", Options{User: "u", CallTimeout: -1}, "CallTimeout"},
		{"negative inflight", Options{User: "u", MaxInFlight: -1}, "MaxInFlight"},
		{"inflight too big", Options{User: "u", MaxInFlight: 257}, "MaxInFlight"},
		{"negative rsize", Options{User: "u", ReadSize: -1}, "ReadSize"},
		{"rsize too big", Options{User: "u", ReadSize: 2 << 20}, "ReadSize"},
		{"rsize too small", Options{User: "u", ReadSize: 4095}, "ReadSize"},
		{"negative maxopen", Options{User: "u", MaxOpenFiles: -1}, "MaxOpenFiles"},
		{"readahead too big", Options{User: "u", ReadAhead: 65 << 20}, "ReadAhead"},
		{"negative maxreadfile", Options{User: "u", MaxReadFile: -1}, "MaxReadFile"},
		{"bad policy", Options{User: "u", HostKeyPolicy: 9}, "HostKeyPolicy"},
		{"no user", Options{}, "no user name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := tt.o.resolved()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if !errors.Is(err, fs.ErrInvalid) {
				t.Fatalf("err = %v does not match ErrInvalid", err)
			}
		})
	}
	// A credentials provider can name the user.
	o := Options{creds: fs.StaticCredentials(fs.Credentials{})}
	if _, err := o.resolved(); err != nil {
		t.Fatalf("provider without user: %v", err)
	}
}

func TestRootArg(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":             ".",
		"/":            "/",
		"/~":           ".",
		"/~/":          "./",
		"/~/music":     "./music",
		"/~/a/b":       "./a/b",
		"/music":       "/music",
		"/a/~/b":       "/a/~/b",
		"/~user/music": "/~user/music",
	} {
		if got := rootArg(in); got != want {
			t.Errorf("rootArg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDialURLErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		url  string
		opts []fs.OpenOption
		want string
	}{
		{"bad URL", "sftp://host:bad/\x00", nil, "parse URL"},
		{"wrong scheme", "http://host/", nil, "want sftp"},
		{"no host", "sftp:///path", nil, "no host"},
		{"unknown parameter", "sftp://u:p@127.0.0.1:1/?nope=1", nil, "nope"},
		{"accept-new from URL", "sftp://u:p@127.0.0.1:1/?hostkey=accept-new", nil, "cannot be set from the URL"},
		{"knownhosts from URL", "sftp://u:p@127.0.0.1:1/?knownhosts=/dev/null", nil, "knownhosts"},
		{"keyfile from URL", "sftp://u:p@127.0.0.1:1/?keyfile=/etc/passwd", nil, "keyfile"},
		{"insecure from URL", "sftp://u:p@127.0.0.1:1/?hostkey=insecure", nil, "cannot be set from text"},
		{"wrong kind option", "sftp://u:p@127.0.0.1:1/", []fs.OpenOption{nfsOption{}}, "option does not apply"},
		{"no user", "sftp://127.0.0.1:1/", nil, "no user name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Dial(context.Background(), tt.url, tt.opts...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), ":p@") {
				t.Fatalf("error leaks the password: %v", err)
			}
		})
	}
}

// nfsOption is a protocol option of another kind.
type nfsOption struct{}

func (nfsOption) ApplyOpen(c *fs.OpenConfig) { c.AddProtocolOption(nfsOption{}, "nfs") }

func TestAgentOptions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		opts       []Option
		wantAgent  bool
		wantSocket string
		wantFiles  []string
	}{
		{name: "defaults"},
		{name: "WithAgent", opts: []Option{WithAgent()}, wantAgent: true},
		{name: "WithAgentSocket implies WithAgent", opts: []Option{WithAgentSocket("/s")}, wantAgent: true, wantSocket: "/s"},
		{name: "WithIdentity appends in order", opts: []Option{WithIdentity("/a"), WithIdentity("/b"), WithIdentity("/c")}, wantFiles: []string{"/a", "/b", "/c"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := apply(tt.opts...)
			if o.Agent != tt.wantAgent || o.AgentSocket != tt.wantSocket || !slices.Equal(o.IdentityFiles, tt.wantFiles) {
				t.Fatalf("options = %+v", o)
			}
		})
	}
}
