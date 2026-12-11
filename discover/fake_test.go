package discover

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/logx"
)

// fakeBackend is a registry.Backend driven by the test.
type fakeBackend struct {
	src registry.Source
	ch  chan registry.Announcement
	err error // returned by Run at once, if set
}

func newFakeBackend(src registry.Source) *fakeBackend {
	return &fakeBackend{src: src, ch: make(chan registry.Announcement, 64)}
}

func (b *fakeBackend) Source() registry.Source { return b.src }

func (b *fakeBackend) Run(ctx context.Context, emit func(registry.Announcement)) error {
	if b.err != nil {
		return b.err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case a := <-b.ch:
			emit(a)
		}
	}
}

func (b *fakeBackend) send(a registry.Announcement) { b.ch <- a }

const testKind = "disctest"

// fakeOpens counts connections per URL; fakeClosed counts closes.
var (
	fakeMu     sync.Mutex
	fakeOpens  = map[string]int{}
	fakeClosed = map[string]int{}
	fakeAddrs  = map[string]netip.Addr{} // fs.WithAddress seen by the last open of each URL
	fakeCreds  atomic.Value              // fs.CredentialsProvider seen by the last open
	fakeLog    atomic.Value              // *slog.Logger seen by the last open
	fakeOpts   atomic.Value              // []string, the option names the last open received
)

type testOpt string

func (o testOpt) ApplyOpen(c *fs.OpenConfig) { c.AddProtocolOption(o, testKind) }

type otherOpt string

func (o otherOpt) ApplyOpen(c *fs.OpenConfig) { c.AddProtocolOption(o, "othertest") }

type fakeFS struct {
	*fs.Memory
	key string
}

func (fakeFS) Type() string { return testKind }

func (f fakeFS) Close() error {
	fakeMu.Lock()
	fakeClosed[f.key]++
	fakeMu.Unlock()
	return nil
}

func init() {
	fs.Register(testKind, func(ctx context.Context, u *url.URL, cfg *fs.OpenConfig) (fs.FS, error) {
		key := u.String()
		// The address the connection goes to: fs.WithAddress, else the host.
		host := u.Hostname()
		if a := cfg.Address(); a.IsValid() {
			host = a.String()
		}
		fakeMu.Lock()
		fakeOpens[key]++
		fakeAddrs[key] = cfg.Address()
		fakeMu.Unlock()
		if host == "192.168.1.50" {
			return nil, fs.ErrPermission
		}
		if host == loginHost {
			if cfg.Credentials == nil {
				return nil, fs.ErrPermission
			}
			if _, err := cfg.Credentials.Credentials(ctx, fs.CredentialRequest{URL: u, Attempt: 1}); err != nil {
				return nil, err
			}
		}
		if host == stallAddr {
			// Takes the credentials, then says nothing until the caller gives up.
			if _, err := cfg.Credentials.Credentials(ctx, fs.CredentialRequest{URL: u, Attempt: 1}); err != nil {
				return nil, err
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if host == dyingAddr || host == flakyAddr {
			files := map[string][]byte{"hello.txt": []byte("hello\n")}
			f := fakeFS{Memory: fs.NewMemory(files), key: key}
			if fakeOpensOf(key) == 1 { // only the first connection is bad
				return flakyFS{fakeFS: f, err: errFlaky(host)}, nil
			}
			return f, nil
		}
		fakeCreds.Store(&cfg.Credentials)
		fakeLog.Store(cfg.Logger)
		var names []string
		for _, v := range cfg.ProtocolOptions(testKind) {
			names = append(names, string(v.(testOpt)))
		}
		fakeOpts.Store(names)
		files := map[string][]byte{
			"hello.txt":       []byte("hello from " + host + "\n"),
			"Albums/a.mp3":    []byte("a"),
			"Albums/b/c.flac": []byte("cc"),
		}
		return fakeFS{Memory: fs.NewMemory(files), key: key}, nil
	})
}

// flakyFS fails every read with err.
type flakyFS struct {
	fakeFS
	err error
}

func (f flakyFS) ReadFileContext(context.Context, string) ([]byte, error) {
	return nil, &fs.PathError{Op: "readfile", Path: "x", Err: f.err}
}

// errFlaky returns what a dead connection reports: fs.ErrClosed for
// dyingAddr, another error (one that says the server changed, say) for
// flakyAddr.
func errFlaky(host string) error {
	if host == dyingAddr {
		return fs.ErrClosed
	}
	return errors.New("server changed")
}

func fakeOpensOf(key string) int {
	fakeMu.Lock()
	defer fakeMu.Unlock()
	return fakeOpens[key]
}

// resetFake forgets what the fake opener counted for the URLs, now and when
// t ends. The counters are package-level, so without it a second run of a
// test (go test -count=2) starts from the first run's totals.
func resetFake(t *testing.T, urls ...string) {
	t.Helper()
	forget := func() {
		fakeMu.Lock()
		defer fakeMu.Unlock()
		for _, u := range urls {
			delete(fakeOpens, u)
			delete(fakeClosed, u)
			delete(fakeAddrs, u)
		}
	}
	forget()
	t.Cleanup(forget)
}

func opens(u string) int {
	fakeMu.Lock()
	defer fakeMu.Unlock()
	return fakeOpens[u]
}

func closes(u string) int {
	fakeMu.Lock()
	defer fakeMu.Unlock()
	return fakeClosed[u]
}

// ann builds a test announcement of the disctest kind.
func ann(src registry.Source, id, name, host string, addr string) registry.Announcement {
	a := registry.Announcement{Source: src, Kind: testKind, ID: id, Name: name, Host: host}
	if addr != "" {
		a.Addrs = []netip.AddrPort{netip.MustParseAddrPort(addr)}
	}
	return a
}

// browse starts discovery with the given fake backends and extra options.
func browse(t *testing.T, bs []*fakeBackend, opts ...fs.OpenOption) *FS {
	t.Helper()
	var all []fs.OpenOption
	for _, b := range bs {
		all = append(all, withBackends(b))
	}
	nb, err := Open(context.Background(), append(all, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nb.Close() })
	return nb
}

func names(t *testing.T, nb *FS) []string {
	t.Helper()
	ents, err := nb.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.Name()
	}
	return out
}

var _ = time.Second

var logxNone logx.Logger
