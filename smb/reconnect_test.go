package smb

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/client"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// swapFS is a MapFS whose files a test may replace while the server runs.
type swapFS struct {
	mu sync.Mutex
	m  fstest.MapFS
}

func (s *swapFS) Open(name string) (gofs.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Open(name)
}

func (s *swapFS) ReadLink(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.ReadLink(name)
}

func (s *swapFS) Lstat(name string) (gofs.FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Lstat(name)
}

func (s *swapFS) put(name string, f *fstest.MapFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[name] = f
}

// connCount returns how many connections the server has seen requests on.
func connCount(srv *smbtest.Server) int {
	n := 0
	for _, r := range srv.Requests() {
		n = max(n, r.Conn+1)
	}
	return n
}

// TestReconnect drops the connection under each operation: the operation
// must succeed on a new connection, and an open file must go on reading
// where it was.
func TestReconnect(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		op   func(f *FS, file *File) error
	}{
		{"Stat", func(f *FS, _ *File) error { _, err := f.Stat("dir/a.txt"); return err }},
		{"ReadDir", func(f *FS, _ *File) error {
			ents, err := f.ReadDir("dir")
			if err == nil && len(ents) != 3 {
				err = errors.New("wrong listing")
			}
			return err
		}},
		{"ReadFile", func(f *FS, _ *File) error {
			b, err := f.ReadFile("hello.txt")
			if err == nil && string(b) != "hello, world\n" {
				err = errors.New("wrong content")
			}
			return err
		}},
		{"Read on an open file", func(_ *FS, file *File) error {
			b := make([]byte, 5)
			n, err := file.Read(b)
			if err == nil && string(b[:n]) != "56789" {
				err = errors.New("read " + string(b[:n]))
			}
			return err
		}},
		{"ReadAt on an open file", func(_ *FS, file *File) error {
			b := make([]byte, 4)
			_, err := file.ReadAt(b, 16)
			if err == nil && string(b) != "0123" {
				err = errors.New("read " + string(b))
			}
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// No read-ahead, so the open file's next Read goes to the server.
			f, srv := dialOpts(t, smbtest.Options{}, testTree(), "?readahead=-1")
			file, err := f.OpenContext(t.Context(), "big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if _, err := file.Read(make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			first := f.c.cur
			if n := srv.DropConnections(); n != 1 {
				t.Fatalf("dropped %d connections, want 1", n)
			}
			<-first.conn.Done()
			if err := tt.op(f, file.(*File)); err != nil {
				t.Fatalf("after the drop: %v", err)
			}
			if got := connCount(srv); got != 2 {
				t.Errorf("%d connections, want 2", got)
			}
			if f.c.cur.gen != 2 {
				t.Errorf("generation %d, want 2", f.c.cur.gen)
			}
		})
	}
}

// TestReconnectLogin checks that a reconnect logs in as before without
// asking the credentials provider again, in share and in host mode.
func TestReconnectLogin(t *testing.T) {
	t.Parallel()
	for _, host := range []bool{false, true} {
		name := "share"
		if host {
			name = "host"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := authServer(t, deny)
			var asked atomic.Int32
			creds := fs.WithCredentials(fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
				asked.Add(1)
				return fs.Credentials{Username: "alice", Password: alicePassword}, nil
			}))
			u := "smb://" + srv.Addr() + "/private"
			if host {
				u = "smb://" + srv.Addr() + "/"
			}
			f, err := Dial(t.Context(), u, creds, WithAllowUnsigned())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			p := "hello.txt"
			if host {
				p = "private/hello.txt"
			}
			if _, err := f.Stat(p); err != nil {
				t.Fatal(err)
			}
			srv.DropConnections()
			<-f.c.cur.conn.Done()
			if _, err := f.ReadFile(p); err != nil {
				t.Fatalf("after the drop: %v", err)
			}
			if host {
				if _, err := f.ReadDir("."); err != nil {
					t.Fatalf("share list after the drop: %v", err)
				}
			}
			if n := asked.Load(); n != 1 {
				t.Errorf("provider asked %d times, want 1", n)
			}
			if f.c.cur.weak {
				t.Error("the new connection logged in anonymously")
			}
		})
	}
}

// TestReconnectAnonymous checks that an anonymous FS stays anonymous.
func TestReconnectAnonymous(t *testing.T) {
	t.Parallel()
	f, srv := dialOpts(t, smbtest.Options{}, testTree(), "")
	srv.DropConnections()
	<-f.c.cur.conn.Done()
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	if !f.c.cur.sess.IsAnonymous() {
		t.Error("the new session is not anonymous")
	}
}

func TestReconnectDisabled(t *testing.T) {
	t.Parallel()
	f, srv := dialOpts(t, smbtest.Options{}, testTree(), "?retrytimeout=-1s")
	srv.DropConnections()
	<-f.c.cur.conn.Done()
	_, err := f.Stat("hello.txt")
	if err == nil || !strings.Contains(err.Error(), "reconnecting is disabled") {
		t.Fatalf("Stat = %v, want a reconnecting-disabled error", err)
	}
	if got := connCount(srv); got != 1 {
		t.Errorf("%d connections, want 1", got)
	}
}

// TestDroppedIsNotClosed checks that a connection the FS dropped itself
// (keepalive failure, timeouts) is not reported as a closed FS, which a
// caller may answer by opening the FS again, and that Close still is.
func TestDroppedIsNotClosed(t *testing.T) {
	t.Parallel()
	f, _ := dialOpts(t, smbtest.Options{}, testTree(), "?retrytimeout=-1s")
	f.c.invalidate(f.c.cur, errors.New("test"))
	<-f.c.cur.conn.Done()
	_, err := f.Stat("hello.txt")
	if err == nil || errors.Is(err, gofs.ErrClosed) || !errors.Is(err, ErrConnLost) {
		t.Fatalf("Stat after a drop = %v, want ErrConnLost and not ErrClosed", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("hello.txt"); !errors.Is(err, gofs.ErrClosed) || errors.Is(err, ErrConnLost) {
		t.Errorf("Stat after Close = %v, want ErrClosed", err)
	}
}

// TestReconnectGivesUp checks that a server that stays away fails the
// operation once RetryTimeout has passed. It runs in a synctest bubble.
func TestReconnectGivesUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "?retrytimeout=300ms")
		_ = srv.Close()
		<-f.c.cur.conn.Done()
		start := time.Now()
		_, err := f.Stat("hello.txt")
		if err == nil || !strings.Contains(err.Error(), "reconnect") {
			t.Fatalf("Stat = %v, want a reconnect error", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("gave up after %v", d)
		}
	})
}

// TestReconnectChanged replaces an open file while the connection is down:
// the next read must fail with ErrChanged instead of mixing two versions.
func TestReconnectChanged(t *testing.T) {
	t.Parallel()
	mod := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tree := &swapFS{m: fstest.MapFS{
		"song.flac": {Data: []byte("first version"), ModTime: mod},
		"same.flac": {Data: []byte("unchanged"), ModTime: mod},
	}}
	f, srv := dialOpts(t, smbtest.Options{}, tree, "?readahead=-1")
	changed, err := f.Open("song.flac")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = changed.Close() }()
	same, err := f.Open("same.flac")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = same.Close() }()
	tree.put("song.flac", &fstest.MapFile{Data: []byte("second, longer version"), ModTime: mod.Add(time.Minute)})
	srv.DropConnections()
	<-f.c.cur.conn.Done()

	_, err = changed.Read(make([]byte, 4))
	if !errors.Is(err, ErrChanged) || !errors.Is(err, fs.ErrChanged) || !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Read of the replaced file = %v, want ErrChanged", err)
	}
	b, err := io.ReadAll(same)
	if err != nil || string(b) != "unchanged" {
		t.Errorf("Read of the unchanged file = %q, %v", b, err)
	}
}

func TestSameFile(t *testing.T) {
	t.Parallel()
	file := clientInfo(7, 100, 5, 6, false)
	dir := clientInfo(7, 0, 5, 6, true)
	tests := []struct {
		name string
		a, b *clientInfoT
		want bool
	}{
		{"same", file, clientInfo(7, 100, 5, 6, false), true},
		{"other id", file, clientInfo(8, 100, 5, 6, false), false},
		{"no ids", clientInfo(0, 100, 5, 6, false), clientInfo(9, 100, 5, 6, false), true},
		{"grew", file, clientInfo(7, 101, 5, 6, false), false},
		{"written", file, clientInfo(7, 100, 9, 6, false), false},
		{"changed", file, clientInfo(7, 100, 5, 9, false), false},
		{"became a directory", file, clientInfo(7, 100, 5, 6, true), false},
		{"directory with new times", dir, clientInfo(7, 0, 9, 9, true), true},
		{"other directory", dir, clientInfo(8, 0, 5, 6, true), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := sameFile(tt.a, tt.b); got != tt.want {
				t.Errorf("sameFile = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestGoneStatus answers one request with each status that means the
// session or tree is gone: the client must reconnect and the call succeed.
func TestGoneStatus(t *testing.T) {
	t.Parallel()
	for _, st := range []wire.Status{wire.StatusNetworkSessionExpired, wire.StatusUserSessionDeleted, wire.StatusNetworkNameDeleted} {
		t.Run(st.String(), func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			f, srv := dialOpts(t, smbtest.Options{Fail: func(r smbtest.Request) uint32 {
				if r.Command == uint16(wire.CmdCreate) && armed.CompareAndSwap(true, false) {
					return uint32(st)
				}
				return 0
			}}, testTree(), "")
			armed.Store(true)
			if _, err := f.Stat("hello.txt"); err != nil {
				t.Fatalf("Stat = %v", err)
			}
			if got := connCount(srv); got != 2 {
				t.Errorf("%d connections, want 2", got)
			}
		})
	}
}

// TestTimeoutsTearDown stalls READs: two timeouts in a row drop the
// connection, so the next read runs on a new one. It runs in a synctest
// bubble.
func TestTimeoutsTearDown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var stall atomic.Bool
		f, srv := dialPipe(t, smbtest.Options{Pend: func(r smbtest.Request) time.Duration {
			if r.Command == uint16(wire.CmdRead) && stall.Load() {
				return -1 // until cancelled
			}
			return 0
		}}, testTree(), "?timeout=200ms&readahead=-1&keepalive=-1s")
		file, err := f.Open("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		ra := file.(io.ReaderAt)
		stall.Store(true)
		first := f.c.cur
		for i := range 2 {
			if _, err := ra.ReadAt(make([]byte, 4), 0); !errors.Is(err, session.ErrTimeout) {
				t.Fatalf("ReadAt %d = %v, want a timeout", i, err)
			}
			if i == 0 && first.dead() {
				t.Fatal("one timeout dropped the connection")
			}
		}
		if !first.dead() {
			t.Fatal("two timeouts in a row left the connection up")
		}
		stall.Store(false)
		b := make([]byte, 5)
		if _, err := ra.ReadAt(b, 0); err != nil || string(b) != "hello" {
			t.Fatalf("ReadAt after the teardown = %q, %v", b, err)
		}
		if got := connCount(srv); got != 2 {
			t.Errorf("%d connections, want 2", got)
		}
	})
}

// TestKeepAlive checks that an idle connection sends ECHO, and that a
// session the server has expired is noticed by the keepalive and replaced.
// It runs in a synctest bubble, with a fake clock.
func TestKeepAlive(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var expire atomic.Bool
		f, srv := dialPipe(t, smbtest.Options{Fail: func(r smbtest.Request) uint32 {
			if r.Command == uint16(wire.CmdEcho) && expire.Load() {
				return uint32(wire.StatusNetworkSessionExpired)
			}
			return 0
		}}, testTree(), "?keepalive=20ms")
		deadline := time.Now().Add(10 * time.Second)
		for countCommand(srv, uint16(wire.CmdEcho)) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("no ECHO on an idle connection")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if f.c.cur.dead() {
			t.Fatal("a successful ECHO dropped the connection")
		}
		first := f.c.cur
		expire.Store(true)
		select {
		case <-first.conn.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the keepalive did not drop an expired session")
		}
		expire.Store(false)
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatalf("Stat after the keepalive dropped the connection: %v", err)
		}
	})
}

// TestKeepAliveSlowEcho checks that an ECHO answered after more than a
// keepalive interval, but within CallTimeout, keeps the connection: a slow
// server or device is not a dead link. It runs in a synctest bubble.
func TestKeepAliveSlowEcho(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{Pend: func(r smbtest.Request) time.Duration {
			if r.Command == uint16(wire.CmdEcho) {
				return 150 * time.Millisecond
			}
			return 0
		}}, testTree(), "?keepalive=20ms&timeout=5s")
		first := f.c.cur
		deadline := time.Now().Add(10 * time.Second)
		for countCommand(srv, uint16(wire.CmdEcho)) < 2 {
			if time.Now().After(deadline) {
				t.Fatal("fewer than two ECHOs")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if first.dead() {
			t.Error("a slow ECHO dropped the connection")
		}
	})
}

// TestKeepAliveOff checks that keepalive=-1s sends no ECHO. It runs in a
// synctest bubble, so the wait is fake time.
func TestKeepAliveOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, srv := dialPipe(t, smbtest.Options{}, testTree(), "?keepalive=-1s")
		time.Sleep(100 * time.Millisecond)
		if n := countCommand(srv, uint16(wire.CmdEcho)); n != 0 {
			t.Errorf("%d ECHO requests with the keepalive off", n)
		}
	})
}

// TestCloseDuringReconnect closes the FS while an operation waits for a
// server that does not come back: the operation must end at once. It runs
// in a synctest bubble.
func TestCloseDuringReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "?retrytimeout=1m")
		_ = srv.Close()
		<-f.c.cur.conn.Done()
		errc := make(chan error, 1)
		go func() {
			_, err := f.Stat("hello.txt")
			errc <- err
		}()
		synctest.Wait() // the redial is waiting to try again
		if err := f.Close(); err != nil {
			t.Errorf("Close = %v", err)
		}
		select {
		case err := <-errc:
			if !errors.Is(err, gofs.ErrClosed) {
				t.Errorf("Stat = %v, want ErrClosed", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Stat still waits after Close")
		}
	})
}

// TestFileCloseAfterReconnect checks that closing a file whose handle died
// with the old connection sends no CLOSE on the new one.
func TestFileCloseAfterReconnect(t *testing.T) {
	t.Parallel()
	f, srv := dialOpts(t, smbtest.Options{}, testTree(), "")
	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	<-f.c.cur.conn.Done()
	if _, err := f.Stat("dir"); err != nil {
		t.Fatal(err)
	}
	before := 0
	for _, r := range srv.Requests() {
		if r.Conn == 1 && r.Command == uint16(wire.CmdClose) {
			before++
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("hello.txt"); err != nil { // a round trip after the close
		t.Fatal(err)
	}
	after := 0
	for _, r := range srv.Requests() {
		if r.Conn == 1 && r.Command == uint16(wire.CmdClose) {
			after++
		}
	}
	if after-before != 1 { // the Stat's own CLOSE only
		t.Errorf("%d CLOSE requests on the new connection, want 1 (the Stat's)", after-before)
	}
}

func TestPermanent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want bool
	}{
		{ErrAuth, true},
		{gofs.ErrNotExist, true},
		{session.ErrProtocol, true},
		{session.ErrDowngrade, true},
		{errors.New("connection refused"), false},
		{context.DeadlineExceeded, false},
	}
	for _, tt := range tests {
		if got := permanent(tt.err); got != tt.want {
			t.Errorf("permanent(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

type clientInfoT = client.Info

// clientInfo builds the file description sameFile compares.
func clientInfo(id uint64, size int64, write, change wire.FileTime, dir bool) *clientInfoT {
	i := &client.Info{FileID: id}
	i.EndOfFile, i.LastWriteTime, i.ChangeTime = size, write, change
	if dir {
		i.Attributes = wire.AttrDirectory
	}
	return i
}

// TestMaxEntries checks that a listing longer than MaxEntries fails, both
// from FS.ReadDir and from an open directory.
func TestMaxEntries(t *testing.T) {
	t.Parallel()
	f, _ := dialOpts(t, smbtest.Options{DirBatch: 1}, testTree(), "?maxentries=2")
	if _, err := f.ReadDir("dir"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadDir = %v, want ErrInvalid", err)
	}
	d, err := f.Open("dir")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, err := d.(gofs.ReadDirFile).ReadDir(-1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("File.ReadDir = %v, want ErrInvalid", err)
	}
	if ents, err := f.ReadDir("links/sub"); err != nil || len(ents) != 1 {
		t.Errorf("a short listing = %d entries, %v", len(ents), err)
	}
}

// TestServerCloseIsConnLost checks that a connection the server closed
// is reported as ErrConnLost, and not as a closed FS, when reconnecting
// is disabled.
func TestServerCloseIsConnLost(t *testing.T) {
	t.Parallel()
	f, srv := dialOpts(t, smbtest.Options{}, testTree(), "?retrytimeout=-1s")
	srv.DropConnections()
	// No wait for the reader: the call that finds the connection down,
	// or fails with it, must give the same answer.
	_, err := f.Stat("hello.txt")
	if err == nil || errors.Is(err, gofs.ErrClosed) || !errors.Is(err, ErrConnLost) {
		t.Fatalf("Stat after the server closed the connection = %v, want ErrConnLost and not ErrClosed", err)
	}
}

// TestConvertTransportErrors checks which failures mean a lost connection.
func TestConvertTransportErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "read after server close", err: fmt.Errorf("smb session: read: %w", io.ErrUnexpectedEOF), want: true},
		{name: "write", err: fmt.Errorf("smb session: write: %w", &net.OpError{Op: "write", Err: syscall.EPIPE}), want: true},
		{name: "closed", err: net.ErrClosed, want: true},
		{name: "deadline is not a lost connection", err: context.DeadlineExceeded},
		{name: "canceled", err: context.Canceled},
		{name: "plain", err: errors.New("x")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := errors.Is(convert(tt.err), ErrConnLost); got != tt.want {
				t.Errorf("convert(%v) is ErrConnLost = %t, want %t", tt.err, got, tt.want)
			}
		})
	}
}
