package ftptest

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Server is an FTP server on 127.0.0.1.
type Server struct {
	// Addr is host:port of the control listener.
	Addr string

	// RootCAs trusts the server's certificate.
	RootCAs *x509.CertPool

	root fs.FS
	opts Options
	ln   net.Listener
	tls  *tls.Config

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	counts map[string]int
	logins int
	resume int // data connections that resumed a TLS session
	data   int // data connections made
	closed bool
	wg     sync.WaitGroup
}

// NewServer starts a server serving root and registers its Close with
// t.Cleanup. A nil opts is the zero [Options].
func NewServer(t testing.TB, root fs.FS, opts *Options) *Server {
	t.Helper()
	s := &Server{root: root, conns: map[net.Conn]struct{}{}, counts: map[string]int{}}
	if opts != nil {
		s.opts = *opts
	}
	if s.opts.TLS != TLSOff {
		cfg, pool, err := selfSigned()
		if err != nil {
			t.Fatalf("ftptest: certificate: %v", err)
		}
		s.tls, s.RootCAs = cfg, pool
	}
	ln, err := s.listen()
	if err != nil {
		t.Fatalf("ftptest: listen: %v", err)
	}
	s.ln, s.Addr = ln, ln.Addr().String()
	s.wg.Go(s.serve)
	t.Cleanup(s.Close)
	return s
}

// Dialer returns the function a client dials with: the in-memory network's
// when Options.Net is set, nil (the default dialer) otherwise.
func (s *Server) Dialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.opts.Net == nil {
		return nil
	}
	return s.opts.Net.DialContext
}

// Close stops the server and closes every connection.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	_ = s.ln.Close()
	s.wg.Wait()
}

// DropAll closes every control connection, as a server restart would.
func (s *Server) DropAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
}

// Count returns how many times the command (upper case) was received.
func (s *Server) Count(cmd string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[cmd]
}

// Logins returns the number of successful logins.
func (s *Server) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// Conns returns the number of open control connections.
func (s *Server) Conns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// DataConns returns the number of data connections made, and how many of
// them resumed a TLS session.
func (s *Server) DataConns() (total, resumed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data, s.resume
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		full := s.opts.MaxConns > 0 && len(s.conns) >= s.opts.MaxConns
		if !full {
			s.conns[c] = struct{}{}
		}
		s.mu.Unlock()
		if full {
			_, _ = io.WriteString(c, "421 Too many connections from your address\r\n")
			_ = c.Close()
			continue
		}
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			newSession(s, c).run()
		})
	}
}

// selfSigned makes a certificate for 127.0.0.1 and localhost.
func selfSigned() (*tls.Config, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ftptest"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		MinVersion:   tls.VersionTLS12,
	}
	return cfg, pool, nil
}

// session is one control connection.
type session struct {
	s   *Server
	raw net.Conn
	nc  net.Conn
	br  *bufio.Reader

	wmu sync.Mutex // guards writes to nc

	user     string
	loggedIn bool
	secure   bool
	prot     bool
	cwd      string
	rest     int64
	pasv     net.Listener
	active   string

	xfer   *transfer
	xferMu sync.Mutex
}

type transfer struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func newSession(s *Server, c net.Conn) *session {
	return &session{s: s, raw: c, nc: c, cwd: "/"}
}

func (ss *session) reply(lines ...string) {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	for _, l := range lines {
		_, _ = io.WriteString(ss.nc, l+"\r\n")
	}
}

func (ss *session) run() {
	defer ss.closePasv()
	defer ss.abort()
	if ss.s.opts.TLS == TLSImplicit {
		tc := tls.Server(ss.raw, ss.s.tls)
		if err := tc.Handshake(); err != nil {
			return
		}
		ss.nc, ss.secure, ss.prot = tc, true, true
	}
	ss.br = bufio.NewReaderSize(ss.nc, 4096)
	if ss.s.opts.Delay120 {
		ss.reply("120 Wait a moment")
	}
	if ss.s.opts.MultiLine {
		ss.reply("220-Welcome to ftptest", "220-This line is 230 not an end", "220 Ready")
	} else {
		ss.reply("220 ftptest ready")
	}
	for {
		line, err := ss.br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)
		ss.s.mu.Lock()
		ss.s.counts[cmd]++
		ss.s.mu.Unlock()
		if ss.s.opts.Fault != nil {
			if f := ss.s.opts.Fault(cmd, arg); f != nil {
				if f.Reply != "" {
					ss.reply(strings.Split(f.Reply, "\n")...)
				}
				if f.Hangup {
					return
				}
				continue
			}
		}
		if !ss.handle(cmd, arg) {
			return
		}
	}
}

// handle runs one command. It returns false to end the session.
func (ss *session) handle(cmd, arg string) bool {
	o := &ss.s.opts
	switch cmd {
	case "QUIT":
		ss.reply("221 Bye")
		return false
	case "NOOP":
		ss.reply("200 OK")
		return true
	case "FEAT":
		ss.feat()
		return true
	case "AUTH":
		ss.auth(arg)
		return true
	case "USER":
		if o.RequireTLS && !ss.secure {
			ss.reply("530 TLS required")
			return true
		}
		ss.user = arg
		ss.loggedIn = false
		if o.LoginOnUSER {
			ss.loggedIn = true
			ss.reply("230 Logged in")
			return true
		}
		ss.reply("331 Password please")
		return true
	case "PASS":
		ss.pass(arg)
		return true
	case "HOST":
		ss.reply("220 Host accepted")
		return true
	case "SYST":
		ss.reply("215 UNIX Type: L8")
		return true
	}
	if !ss.loggedIn {
		ss.reply("530 Please log in")
		return true
	}
	ss.command(cmd, arg)
	return true
}

func (ss *session) feat() {
	o := &ss.s.opts
	if o.NoFEAT {
		ss.reply("502 FEAT not implemented")
		return
	}
	lines := []string{"211-Features:", " UTF8", " SIZE", " MDTM", " EPSV", " HOST"}
	if !o.NoMLSD {
		lines = append(lines, " MLST type*;size*;modify*;unique*;perm*;UNIX.mode;")
	}
	if !o.NoREST {
		lines = append(lines, " REST STREAM")
	}
	if o.TLS != TLSOff {
		lines = append(lines, " AUTH TLS", " PBSZ", " PROT")
	}
	ss.reply(append(lines, "211 End")...)
}

func (ss *session) auth(arg string) {
	if ss.s.opts.TLS != TLSExplicit || ss.secure || !strings.EqualFold(arg, "TLS") {
		ss.reply("504 AUTH not available")
		return
	}
	ss.reply("234 Proceed with negotiation")
	tc := tls.Server(ss.raw, ss.s.tls)
	if err := tc.Handshake(); err != nil {
		_ = ss.raw.Close()
		return
	}
	ss.wmu.Lock()
	ss.nc = tc
	ss.wmu.Unlock()
	ss.br = bufio.NewReaderSize(tc, 4096)
	ss.secure = true
}

func (ss *session) pass(arg string) {
	o := &ss.s.opts
	anon := ss.user == "anonymous" || ss.user == "ftp"
	ok := false
	switch {
	case anon:
		ok = len(o.Users) == 0 || o.Anonymous
	case o.Users != nil:
		pw, known := o.Users[ss.user]
		ok = known && pw == arg
	}
	if !ok {
		ss.reply("530 Login incorrect")
		return
	}
	ss.loggedIn = true
	ss.s.mu.Lock()
	ss.s.logins++
	ss.s.mu.Unlock()
	ss.reply("230 Logged in")
}

// command runs a command that needs a login.
func (ss *session) command(cmd, arg string) {
	o := &ss.s.opts
	switch cmd {
	case "OPTS", "TYPE", "MODE", "STRU":
		ss.reply("200 OK")
	case "PBSZ":
		if !ss.secure {
			ss.reply("503 Use AUTH first")
			return
		}
		ss.reply("200 PBSZ=0")
	case "PROT":
		switch {
		case !ss.secure:
			ss.reply("503 Use AUTH first")
		case strings.EqualFold(arg, "P"):
			ss.prot = true
			ss.reply("200 Protection set to Private")
		case strings.EqualFold(arg, "C") && !o.RequireTLS:
			ss.prot = false
			ss.reply("200 Protection set to Clear")
		default:
			ss.reply("536 Not supported")
		}
	case "PWD", "XPWD":
		ss.reply(`257 "` + strings.ReplaceAll(ss.cwd, `"`, `""`) + `" is the current directory`)
	case "CWD":
		p, ok := ss.resolve(arg)
		if !ok || !ss.isDir(p) {
			ss.reply("550 No such directory")
			return
		}
		ss.cwd = p
		if o.MultiLine {
			ss.reply("250-Directory changed", "250 OK")
		} else {
			ss.reply("250 OK")
		}
	case "CDUP":
		ss.cwd = path.Dir(ss.cwd)
		ss.reply("250 OK")
	case "SIZE", "MDTM":
		ss.sizeOrTime(cmd, arg)
	case "MLST":
		ss.mlst(arg)
	case "EPSV":
		if o.NoEPSV {
			ss.reply("502 EPSV not implemented")
			return
		}
		if err := ss.listen(); err != nil {
			ss.reply("425 Cannot open data connection")
			return
		}
		ss.reply(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", ss.pasv.Addr().(*net.TCPAddr).Port))
	case "PASV":
		if err := ss.listen(); err != nil {
			ss.reply("425 Cannot open data connection")
			return
		}
		ip := o.PASVAddr
		if !ip.IsValid() {
			ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		a := ip.As4()
		p := ss.pasv.Addr().(*net.TCPAddr).Port
		ss.reply(fmt.Sprintf("227 Entering Passive Mode (%d,%d,%d,%d,%d,%d).", a[0], a[1], a[2], a[3], p>>8, p&0xff))
	case "PORT", "EPRT":
		ss.port(cmd, arg)
	case "REST":
		n, err := strconv.ParseInt(arg, 10, 64)
		if o.NoREST || err != nil || n < 0 {
			ss.reply("502 REST not implemented")
			return
		}
		ss.rest = n
		ss.reply(fmt.Sprintf("350 Restarting at %d", n))
	case "RETR", "LIST", "NLST", "MLSD":
		ss.transfer(cmd, arg)
	case "ABOR":
		if ss.abort() {
			ss.reply("226 Abort successful")
		} else {
			ss.reply("225 No transfer to abort")
		}
	default:
		ss.reply("502 Command not implemented")
	}
}

// resolve turns a command argument into a clean absolute path.
func (ss *session) resolve(arg string) (string, bool) {
	if arg == "" {
		return ss.cwd, true
	}
	if !strings.HasPrefix(arg, "/") {
		arg = path.Join(ss.cwd, arg)
	}
	p := path.Clean(arg)
	for link, target := range ss.s.opts.Links {
		if p == link {
			return target, true
		}
		if rest, ok := strings.CutPrefix(p, link+"/"); ok {
			return path.Join(target, rest), true
		}
	}
	return p, true
}

// fsPath maps an absolute path to the [io/fs] name.
func fsPath(p string) string {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return "."
	}
	return p
}

func (ss *session) stat(p string) (fs.FileInfo, error) {
	name := fsPath(p)
	if !fs.ValidPath(name) {
		return nil, fs.ErrNotExist
	}
	return fs.Stat(ss.s.root, name)
}

func (ss *session) isDir(p string) bool {
	fi, err := ss.stat(p)
	return err == nil && fi.IsDir()
}

func (ss *session) sizeOrTime(cmd, arg string) {
	if ss.s.opts.NoSIZE {
		ss.reply("502 Not implemented")
		return
	}
	p, _ := ss.resolve(arg)
	fi, err := ss.stat(p)
	if err != nil || fi.IsDir() {
		ss.reply("550 Not a regular file")
		return
	}
	if cmd == "SIZE" {
		ss.reply(fmt.Sprintf("213 %d", fi.Size()))
		return
	}
	ss.reply("213 " + fi.ModTime().UTC().Format("20060102150405"))
}

func (ss *session) mlst(arg string) {
	if ss.s.opts.NoMLSD {
		ss.reply("502 Not implemented")
		return
	}
	p, _ := ss.resolve(arg)
	fi, err := ss.stat(p)
	if err != nil {
		ss.reply("550 No such file or directory")
		return
	}
	ss.reply("250-Listing "+p, " "+facts(p, fi, ss.s.opts.SizeFactDelta)+" "+p, "250 End")
}

// facts formats the MLSD facts of fi.
func facts(p string, fi fs.FileInfo, delta int64) string {
	h := fnv.New64a()
	_, _ = io.WriteString(h, p)
	typ, perm := "file", "r"
	if fi.IsDir() {
		typ, perm = "dir", "el"
	}
	return fmt.Sprintf("type=%s;size=%d;modify=%s;unique=%x;perm=%s;UNIX.mode=0%o;",
		typ, fi.Size()+delta, fi.ModTime().UTC().Format("20060102150405.000"), h.Sum64(), perm, fi.Mode().Perm())
}

func (ss *session) listen() error {
	ss.closePasv()
	ss.active = ""
	ln, err := ss.s.listen()
	if err != nil {
		return err
	}
	ss.pasv = ln
	if ss.prot && (ss.s.opts.BlockProtectedData || ss.s.opts.BlockData != nil && ss.s.opts.BlockData()) {
		_ = ln.Close() // the port is announced, and refuses connections
	}
	return nil
}

func (ss *session) closePasv() {
	if ss.pasv != nil {
		_ = ss.pasv.Close()
		ss.pasv = nil
	}
}

// refuse answers a transfer command it won't run. Like vsftpd, it first
// takes the client's passive data connection, if one arrives soon, and
// closes it without TLS, so a client that started a handshake sees it fail.
func (ss *session) refuse(reply string) {
	if tl, ok := ss.pasv.(deadlineListener); ok {
		_ = tl.SetDeadline(time.Now().Add(time.Second))
		if c, err := tl.Accept(); err == nil {
			_ = c.Close()
		}
	}
	ss.closePasv()
	ss.reply(reply)
}

func (ss *session) port(cmd, arg string) {
	if ss.s.opts.NoActive {
		ss.reply("502 Not implemented")
		return
	}
	var addr string
	if cmd == "PORT" {
		var v [6]int
		parts := strings.Split(arg, ",")
		if len(parts) != 6 {
			ss.reply("501 Bad PORT")
			return
		}
		for i, s := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 || n > 255 {
				ss.reply("501 Bad PORT")
				return
			}
			v[i] = n
		}
		addr = fmt.Sprintf("%d.%d.%d.%d:%d", v[0], v[1], v[2], v[3], v[4]<<8|v[5])
	} else {
		f := strings.Split(arg, "|")
		if len(f) != 5 {
			ss.reply("501 Bad EPRT")
			return
		}
		addr = net.JoinHostPort(f[2], f[3])
	}
	ss.closePasv()
	ss.active = addr
	ss.reply("200 PORT command successful")
}

// dataConn opens the data connection for a transfer.
func (ss *session) dataConn(ctx context.Context) (net.Conn, error) {
	var c net.Conn
	switch {
	case ss.pasv != nil:
		ln := ss.pasv
		ss.pasv = nil
		defer func() { _ = ln.Close() }()
		if tl, ok := ln.(deadlineListener); ok {
			_ = tl.SetDeadline(time.Now().Add(5 * time.Second))
		}
		var err error
		if c, err = ln.Accept(); err != nil {
			return nil, err
		}
	case ss.active != "":
		var d net.Dialer
		var err error
		if c, err = d.DialContext(ctx, "tcp", ss.active); err != nil {
			return nil, err
		}
		ss.active = ""
	default:
		return nil, fmt.Errorf("no PASV or PORT")
	}
	ss.s.mu.Lock()
	ss.s.data++
	ss.s.mu.Unlock()
	return c, nil
}

// transfer runs RETR, LIST, NLST or MLSD. The data goes out from a
// goroutine, so that ABOR can arrive meanwhile.
func (ss *session) transfer(cmd, arg string) {
	o := &ss.s.opts
	rest := ss.rest
	ss.rest = 0
	var body func(w io.Writer) error
	p, _ := ss.resolve(arg)
	if cmd == "LIST" && strings.HasPrefix(arg, "-") {
		p = ss.cwd
	}
	fi, err := ss.stat(p)
	switch {
	case err != nil:
		ss.refuse("550 No such file or directory")
		return
	case cmd == "RETR" && fi.IsDir():
		ss.refuse("550 Not a regular file")
		return
	case cmd == "MLSD" && o.NoMLSD:
		ss.refuse("502 Not implemented")
		return
	case cmd == "MLSD" && !fi.IsDir():
		ss.refuse("501 Not a directory")
		return
	}
	switch cmd {
	case "RETR":
		body = func(w io.Writer) error { return ss.retr(w, p, rest) }
	default:
		body = func(w io.Writer) error { return ss.list(w, cmd, p, fi) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &transfer{cancel: cancel, done: make(chan struct{})}
	ss.xferMu.Lock()
	ss.xfer = t
	ss.xferMu.Unlock()
	go func() {
		defer close(t.done)
		defer cancel()
		ss.run1(ctx, cmd, body)
	}()
}

func (ss *session) run1(ctx context.Context, cmd string, body func(io.Writer) error) {
	o := &ss.s.opts
	c, err := ss.dataConn(ctx)
	if err != nil {
		ss.reply("425 Cannot open data connection")
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	ss.reply("150 Opening BINARY mode data connection for " + cmd)
	var w io.Writer = c
	if ss.prot {
		tc := tls.Server(c, ss.s.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			ss.reply("425 TLS handshake failed")
			return
		}
		resumed := tc.ConnectionState().DidResume
		ss.s.mu.Lock()
		if resumed {
			ss.s.resume++
		}
		ss.s.mu.Unlock()
		if o.RequireReuse && !resumed {
			ss.reply("425 Unable to build data connection: TLS session of data connection not resumed")
			return
		}
		defer func() { _ = tc.Close() }()
		w = tc
	}
	err = body(w)
	switch {
	case ctx.Err() != nil:
		ss.reply("426 Connection closed; transfer aborted")
	case errors.Is(err, errTruncate):
		if !o.NoFinalReply {
			ss.reply("451 Transfer aborted: local error")
		}
	case err != nil:
		ss.reply("426 Connection closed; transfer aborted")
	default:
		ss.reply("226 Transfer complete")
	}
}

var errTruncate = fmt.Errorf("truncated on purpose")

func (ss *session) retr(w io.Writer, p string, rest int64) error {
	o := &ss.s.opts
	f, err := ss.s.root.Open(fsPath(p))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && rest > fi.Size() {
		rest = fi.Size()
	}
	if rest > 0 {
		if sk, ok := f.(io.Seeker); ok {
			if _, err := sk.Seek(rest, io.SeekStart); err != nil {
				return err
			}
		} else if _, err := io.CopyN(io.Discard, f, rest); err != nil {
			return err
		}
	}
	buf := make([]byte, 16<<10)
	if o.ChunkSize > 0 {
		buf = make([]byte, o.ChunkSize)
	}
	sent := rest
	for {
		n, err := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if o.TruncateAfter > 0 && sent+int64(n) > o.TruncateAfter {
				chunk = chunk[:max(o.TruncateAfter-sent, 0)]
				_, _ = w.Write(chunk)
				return errTruncate
			}
			if o.ShortAfter > 0 && sent+int64(n) > o.ShortAfter {
				_, _ = w.Write(chunk[:max(o.ShortAfter-sent, 0)])
				return nil
			}
			if _, werr := w.Write(chunk); werr != nil {
				return werr
			}
			sent += int64(n)
			if o.ChunkDelay > 0 {
				time.Sleep(o.ChunkDelay)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// dripWriter writes in chunks of size bytes and sleeps delay after each.
type dripWriter struct {
	w     io.Writer
	size  int
	delay time.Duration
}

func (d *dripWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		m := min(len(p), d.size)
		k, err := d.w.Write(p[:m])
		n += k
		if err != nil {
			return n, err
		}
		p = p[m:]
		time.Sleep(d.delay)
	}
	return n, nil
}

func (ss *session) list(w io.Writer, cmd, p string, fi fs.FileInfo) error {
	o := &ss.s.opts
	if o.ChunkSize > 0 && o.ChunkDelay > 0 {
		w = &dripWriter{w: w, size: o.ChunkSize, delay: o.ChunkDelay}
	}
	var ents []fs.FileInfo
	if fi.IsDir() {
		des, err := fs.ReadDir(ss.s.root, fsPath(p))
		if err != nil {
			return err
		}
		for _, d := range des {
			if i, err := d.Info(); err == nil {
				ents = append(ents, i)
			}
		}
	} else {
		ents = []fs.FileInfo{fi}
	}
	bw := bufio.NewWriter(w)
	if cmd == "MLSD" {
		_, _ = fmt.Fprintf(bw, "type=cdir;modify=%s; .\r\n", fi.ModTime().UTC().Format("20060102150405"))
		_, _ = fmt.Fprintf(bw, "type=pdir;modify=%s; ..\r\n", fi.ModTime().UTC().Format("20060102150405"))
	}
	if cmd == "LIST" && o.ListFormat == ListUnix {
		_, _ = fmt.Fprintf(bw, "total %d\r\n", len(ents))
	}
	for _, e := range ents {
		switch {
		case cmd == "NLST":
			_, _ = fmt.Fprintf(bw, "%s\r\n", e.Name())
		case cmd == "MLSD":
			_, _ = fmt.Fprintf(bw, "%s %s\r\n", facts(path.Join(p, e.Name()), e, o.SizeFactDelta), e.Name())
		case o.ListFormat == ListDOS:
			_, _ = fmt.Fprintf(bw, "%s\r\n", dosLine(e))
		case o.ListFormat == ListGarbage:
			_, _ = fmt.Fprintf(bw, "?? %s ??\r\n", e.Name())
		default:
			_, _ = fmt.Fprintf(bw, "%s\r\n", unixLine(e))
		}
	}
	if fi.IsDir() {
		for link, target := range o.Links {
			if path.Dir(link) != p {
				continue
			}
			name := path.Base(link)
			switch {
			case cmd == "NLST":
				_, _ = fmt.Fprintf(bw, "%s\r\n", name)
			case cmd == "MLSD":
				_, _ = fmt.Fprintf(bw, "type=OS.unix=slink:%s;modify=20170105000000; %s\r\n", target, name)
			case o.ListFormat == ListUnix:
				_, _ = fmt.Fprintf(bw, "lrwxrwxrwx    1 ftp      ftp  %10d Jan  5  2017 %s -> %s\r\n", len(target), name, target)
			}
		}
	}
	if cmd != "NLST" {
		for _, l := range o.ExtraList {
			_, _ = fmt.Fprintf(bw, "%s\r\n", l)
		}
	}
	return bw.Flush()
}

func unixLine(fi fs.FileInfo) string {
	mode := []byte("-rw-r--r--")
	if fi.IsDir() {
		mode = []byte("drwxr-xr-x")
	}
	t := fi.ModTime().UTC()
	when := t.Format("Jan _2 15:04")
	if time.Since(t) > 180*24*time.Hour || t.After(time.Now().Add(24*time.Hour)) {
		when = t.Format("Jan _2  2006")
	}
	return fmt.Sprintf("%s    1 ftp      ftp  %10d %s %s", mode, fi.Size(), when, fi.Name())
}

func dosLine(fi fs.FileInfo) string {
	t := fi.ModTime().UTC().Format("01-02-06  03:04PM")
	if fi.IsDir() {
		return fmt.Sprintf("%s       <DIR>          %s", t, fi.Name())
	}
	return fmt.Sprintf("%s  %20d %s", t, fi.Size(), fi.Name())
}

// abort cancels a running transfer and waits for its reply. It reports
// whether there was one.
func (ss *session) abort() bool {
	ss.xferMu.Lock()
	t := ss.xfer
	ss.xfer = nil
	ss.xferMu.Unlock()
	if t == nil {
		return false
	}
	select {
	case <-t.done:
		return false
	default:
	}
	t.cancel()
	<-t.done
	return true
}

// listen opens a listener on a free port, in memory when Options.Net is set.
func (s *Server) listen() (net.Listener, error) {
	if s.opts.Net != nil {
		return s.opts.Net.Listen(), nil
	}
	return net.Listen("tcp", "127.0.0.1:0")
}

// deadlineListener is a listener whose Accept can time out, as a
// [net.TCPListener] and a [memnet.Listener] do.
type deadlineListener interface {
	net.Listener
	SetDeadline(t time.Time) error
}
