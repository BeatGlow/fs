//go:build integration

package ftp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
)

// These scenarios run against the extra vsftpd containers of
// test/integration/vsftpd-variants (make ftp-variants-up, or make
// ftp-scenarios, which also starts the stock servers). Each one is skipped
// unless its variable is set:
//
//	FTP_TEST_VSFTPD_NOREUSE    host:port of vsftpd with require_ssl_reuse=NO
//	FTP_TEST_VSFTPD_PASVADDR   host:port of vsftpd advertising 10.255.255.1 in PASV replies
//	FTP_TEST_VSFTPD_RESTART    host:port of vsftpd with max_per_ip=4, for restarts and many readers
//	FTP_TEST_RESTART_CONTAINER name of that container, for docker restart
//	FTP_TEST_VARIANTS_CA       the three servers' certificates, a path list
//	FTP_TEST_USER, FTP_TEST_PASSWORD as for the stock servers
//
// The scenarios that share a container are not parallel, so one never
// disturbs another.

// bogusPasvHost is the address the pasvaddr container puts in its PASV
// replies. 10.255.255.1 is private and has no route from the test host.
const bogusPasvHost = "10.255.255.1"

func variantEnv(t *testing.T, envName string) (addr string, e integrationEnv) {
	t.Helper()
	addr = os.Getenv(envName)
	if addr == "" {
		t.Skipf("%s is not set (see test/integration/vsftpd-variants)", envName)
	}
	e = integrationEnv{user: os.Getenv("FTP_TEST_USER"), password: os.Getenv("FTP_TEST_PASSWORD")}
	ca := os.Getenv("FTP_TEST_VARIANTS_CA")
	if ca == "" {
		t.Skip("FTP_TEST_VARIANTS_CA is not set (see test/integration/vsftpd-variants)")
	}
	e.roots = x509.NewCertPool()
	for _, p := range filepath.SplitList(ca) {
		pem, err := os.ReadFile(p) //nolint:gosec // a path the test runner gives
		if err != nil {
			t.Fatalf("FTP_TEST_VARIANTS_CA: %v", err)
		}
		if !e.roots.AppendCertsFromPEM(pem) {
			t.Fatalf("FTP_TEST_VARIANTS_CA: no certificate in %s", p)
		}
	}
	return addr, e
}

// dialLog is a dialer that records every address the file system dials
// and the most control connections it had open at once.
type dialLog struct {
	control string // the host:port of the control connection

	mu       sync.Mutex
	dialed   []string
	open     int
	peak     int
	refuseIn string // a host the dialer refuses to reach, "" for none
}

func (d *dialLog) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	refuse := d.refuseIn != "" && strings.HasPrefix(addr, d.refuseIn+":")
	d.mu.Unlock()
	if refuse {
		return nil, fmt.Errorf("test dialer: %s is unreachable", addr)
	}
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil || addr != d.control {
		return c, err
	}
	d.mu.Lock()
	d.open++
	d.peak = max(d.peak, d.open)
	d.mu.Unlock()
	return &countedConn{Conn: c, done: func() { d.mu.Lock(); d.open--; d.mu.Unlock() }}, nil
}

func (d *dialLog) dialedHost(host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.dialed {
		if strings.HasPrefix(a, host+":") {
			return true
		}
	}
	return false
}

func (d *dialLog) peakControl() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peak
}

// TestIntegrationNoSSLReuse runs the stock checks over explicit TLS against
// a server that does not require data connections to resume the control
// session. The client resumes anyway; either way every transfer must work.
func TestIntegrationNoSSLReuse(t *testing.T) {
	addr, e := variantEnv(t, "FTP_TEST_VSFTPD_NOREUSE")
	for _, v := range []variant{
		{name: "explicit", scheme: "ftp", addr: addr, user: true, query: "tls=explicit"},
		{name: "explicit-tls12", scheme: "ftp", addr: addr, user: true, query: "tls=explicit&tlsmax=1.2"},
		{name: "explicit-noepsv", scheme: "ftp", addr: addr, user: true, query: "tls=explicit&noepsv"},
		{name: "explicit-list", scheme: "ftp", addr: addr, user: true, query: "tls=explicit&nomlsd"},
		{name: "required-anonymous", scheme: "ftp", addr: addr, query: "tls=required"},
	} {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()
			checkTree(t, dialIntegration(t, e, v.url(e)))
		})
	}
}

// pasvReply logs in anonymously over plain FTP and returns the reply to
// PASV, so a test can see what the server advertises.
func pasvReply(t *testing.T, addr string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(conn)
	reply := func() string {
		t.Helper()
		var last string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("reading a reply: %v", err)
			}
			last = strings.TrimRight(line, "\r\n")
			if len(last) >= 4 && last[3] == ' ' {
				return last
			}
		}
	}
	send := func(cmd string) string {
		t.Helper()
		if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
			t.Fatal(err)
		}
		return reply()
	}
	reply() // the greeting
	if r := send("USER anonymous"); !strings.HasPrefix(r, "331") && !strings.HasPrefix(r, "230") {
		t.Fatalf("USER: %s", r)
	}
	if r := send("PASS test@example.com"); !strings.HasPrefix(r, "230") {
		t.Fatalf("PASS: %s", r)
	}
	r := send("PASV")
	_, _ = io.WriteString(conn, "QUIT\r\n")
	return r
}

// TestIntegrationPasvAddress runs against a server that advertises an
// unreachable address in its PASV replies, as one behind NAT does. By
// default the client dials the control connection's peer instead, so every
// transfer works; with pasvaddr=server it refuses the foreign address
// (ErrForeign) unless foreignpasv is set too, and then it does dial the
// advertised address. EPSV replies carry no address, so the policy cannot
// matter while EPSV works.
func TestIntegrationPasvAddress(t *testing.T) {
	addr, e := variantEnv(t, "FTP_TEST_VSFTPD_PASVADDR")
	if r := pasvReply(t, addr); !strings.Contains(r, strings.ReplaceAll(bogusPasvHost, ".", ",")) {
		t.Fatalf("the server does not advertise %s in PASV replies, so this test proves nothing: %s", bogusPasvHost, r)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		query string
		// wantErr is the sentinel the read must fail with; nil means success.
		wantErr error
		// wantFail is true when the read fails with an error that has no
		// sentinel, because the advertised address was dialed and refused.
		wantFail bool
		// wantBogusDial is whether the file system must have dialed the
		// advertised address.
		wantBogusDial bool
	}{
		{name: "epsv", query: "tls=none"},
		{name: "epsv with policy server", query: "tls=none&pasvaddr=server"},
		{name: "pasv uses the control host", query: "tls=none&noepsv"},
		{name: "pasv with policy control", query: "tls=none&noepsv&pasvaddr=control"},
		{name: "pasv with policy server refuses the foreign address", query: "tls=none&noepsv&pasvaddr=server", wantErr: ErrForeign},
		{name: "pasv with foreignpasv dials the advertised address", query: "tls=none&noepsv&pasvaddr=server&foreignpasv", wantFail: true, wantBogusDial: true},
		{name: "explicit TLS over pasv", query: "tls=explicit&noepsv"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dl := &dialLog{control: addr, refuseIn: bogusPasvHost}
			rawURL := (&url.URL{Scheme: "ftp", User: url.UserPassword(e.user, e.password), Host: addr, Path: "/", RawQuery: tc.query}).String()
			f := dialIntegration(t, e, rawURL, WithDialer(dl.dial), WithTimeouts(0, 0, 5*time.Second, -1))
			got, err := f.ReadFile("big.bin")
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("ReadFile = %v, want %v", err, tc.wantErr)
				}
			case tc.wantFail:
				if err == nil {
					t.Error("ReadFile succeeded, want a failure from the unreachable advertised address")
				}
			case err != nil:
				t.Errorf("ReadFile = %v", err)
			default:
				sum := sha256.Sum256(got)
				want, err := f.ReadFile("big.bin.sha256")
				if err != nil {
					t.Fatal(err)
				}
				if hex.EncodeToString(sum[:]) != strings.TrimSpace(string(want)) {
					t.Errorf("sha256 of big.bin is %x, want %s", sum, want)
				}
			}
			if dl.dialedHost(bogusPasvHost) != tc.wantBogusDial {
				t.Errorf("dialed %s = %v, want %v", bogusPasvHost, dl.dialedHost(bogusPasvHost), tc.wantBogusDial)
			}
			if !tc.wantBogusDial && tc.wantErr == nil && !dl.dialedHost(host) {
				t.Errorf("no data connection to the control host %s", host)
			}
		})
	}
}

func readSum(t *testing.T, f *FS, name string) string {
	t.Helper()
	want, err := f.ReadFile(name + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(want))
}

// TestIntegrationRestartMidRead restarts the vsftpd container while
// big.bin is half read. ftp/doc.go promises that a cut transfer fails with
// ErrTruncated and that the next read restarts the transfer with REST, so
// the sequence must end with the right checksum and no ErrChanged (the
// restarted server serves the same file). New opens and a new file system
// work afterwards. It is not parallel: it owns its container, and
// TestIntegrationManyReaders runs after it on the same one.
func TestIntegrationRestartMidRead(t *testing.T) {
	addr, e := variantEnv(t, "FTP_TEST_VSFTPD_RESTART")
	name := os.Getenv("FTP_TEST_RESTART_CONTAINER")
	if name == "" {
		t.Skip("FTP_TEST_RESTART_CONTAINER is not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	rawURL := "ftp://" + addr + "/?tls=none"
	f := dialIntegration(t, e, rawURL, WithReads(0, -1))
	wantSum := readSum(t, f, "big.bin")

	file, err := f.OpenContext(ctx, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	if _, err := io.CopyN(h, file, 1<<20); err != nil {
		t.Fatalf("first MiB: %v", err)
	}

	if out, err := exec.CommandContext(ctx, "docker", "restart", "-t", "1", name).CombinedOutput(); err != nil { //nolint:gosec // the container name comes from the test runner
		t.Fatalf("docker restart: %v: %s", err, out)
	}

	// The cut transfer fails once with ErrTruncated; reading on resumes
	// with REST at the offset reached. The server may still be starting
	// when the first retry runs, so allow a few failures.
	var failures []error
	deadline := time.Now().Add(90 * time.Second)
	for {
		_, err := io.Copy(h, file)
		if err == nil {
			break
		}
		if errors.Is(err, fs.ErrChanged) {
			t.Fatalf("read after the restart: %v; the file did not change", err)
		}
		failures = append(failures, err)
		if len(failures) > 5 || time.Now().After(deadline) {
			t.Fatalf("read does not recover after the restart: %q", failures)
		}
		time.Sleep(time.Second)
	}
	if len(failures) > 0 && !errors.Is(failures[0], ErrTruncated) {
		t.Errorf("the transfer cut by the restart failed with %v, want ErrTruncated", failures[0])
	}
	t.Logf("failures across the restart: %q", failures)
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSum {
		t.Errorf("sha256 after the restart = %s, want %s", got, wantSum)
	}

	// New opens on the same file system, and a new file system, work.
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Errorf("ReadFile after the restart = %q, %v", got, err)
	}
	g := dialIntegration(t, e, rawURL)
	if got, err := g.ReadFile("big.bin"); err != nil || len(got) != bigSize {
		t.Errorf("new file system: ReadFile(big.bin) = %d bytes, %v", len(got), err)
	}
}

// TestIntegrationManyReadersConnLimit reads big.bin from 50 goroutines at
// MaxConns=4 against a server that allows 4 sessions per address
// (max_per_ip=4). Every checksum must match, the client must never hold
// more than 4 control connections, and the server must never have had to
// refuse one: a refusal (421) would shrink the pool below 4.
func TestIntegrationManyReadersConnLimit(t *testing.T) {
	addr, e := variantEnv(t, "FTP_TEST_VSFTPD_RESTART")
	const readers, conns = 50, 4
	dl := &dialLog{control: addr}
	f := dialIntegration(t, e, "ftp://"+addr+"/?tls=none",
		WithMaxConns(conns), WithReads(0, -1), WithDialer(dl.dial), WithTimeouts(0, 0, 0, -1))
	want := readSum(t, f, "big.bin")

	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() {
			file, err := f.Open("big.bin")
			if err != nil {
				t.Errorf("reader %d: Open: %v", i, err)
				return
			}
			defer func() { _ = file.Close() }()
			h := sha256.New()
			n, err := io.Copy(h, file)
			if err != nil || n != bigSize {
				t.Errorf("reader %d: read %d bytes, %v", i, n, err)
				return
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				t.Errorf("reader %d: sha256 %s, want %s", i, got, want)
			}
		})
	}
	wg.Wait()
	if peak := dl.peakControl(); peak > conns {
		t.Errorf("%d control connections open at once, want at most MaxConns %d", peak, conns)
	}
	if got := f.c.pool.Max(); got != conns {
		t.Errorf("pool cap = %d, want %d: the server refused a login the client should not have made", got, conns)
	}
}
