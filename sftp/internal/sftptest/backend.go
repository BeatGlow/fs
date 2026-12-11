package sftptest

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BeatGlow/fs/sftp/internal/wire"
)

const (
	// serverMaxFrame is the largest frame the server accepts. Requests are
	// small; this only bounds hostile clients.
	serverMaxFrame = 1 << 20
	maxLinkHops    = 40
)

// Backend is the SFTP side of the fake server. One Backend can serve many
// connections; they share its faults and statistics.
type Backend struct {
	root   fs.FS
	opts   Options
	faults Faults
	stats  stats

	mu     sync.Mutex
	nextID uint64
}

// NewBackend returns a [Backend] serving root. A nil opts is the zero
// [Options].
func NewBackend(root fs.FS, opts *Options) *Backend {
	b := &Backend{root: root}
	if opts != nil {
		b.opts = *opts
	}
	return b
}

// Faults returns the fault rules, which tests may change while serving.
func (b *Backend) Faults() *Faults { return &b.faults }

// Stats returns a snapshot of the counters.
func (b *Backend) Stats() Stats { return b.stats.snapshot() }

// session is the state of one SFTP connection.
type session struct {
	b    *Backend
	rw   io.ReadWriteCloser
	wmu  sync.Mutex
	hmu  sync.Mutex
	hs   map[string]*handle
	done chan struct{}
	once sync.Once
}

type handle struct {
	path    string // SFTP path it was opened with
	file    fs.File
	dir     bool
	entries []wire.NameEntry
	pos     int
}

// Serve runs one SFTP session over rw until the peer closes it or a fault
// drops it, then closes rw. It returns nil on a clean end of stream.
func (b *Backend) Serve(rw io.ReadWriteCloser) error {
	s := &session{b: b, rw: rw, hs: make(map[string]*handle), done: make(chan struct{})}
	b.stats.add(func(st *Stats) { st.Sessions++ })
	var wg sync.WaitGroup
	defer func() {
		s.drop() // wakes handlers that hang or delay
		wg.Wait()
		s.closeAll()
	}()

	// INIT must come first.
	typ, payload, err := wire.ReadFrame(rw, serverMaxFrame)
	if err != nil {
		return cleanEOF(err)
	}
	if typ != wire.TypeInit {
		return fmt.Errorf("sftptest: first packet is %v, want INIT", typ)
	}
	in, err := wire.Unmarshal(typ, payload, wire.Limits{})
	if err != nil {
		return err
	}
	b.stats.add(func(st *Stats) {
		if st.Requests == nil {
			st.Requests = make(map[wire.Type]int)
		}
		st.Requests[wire.TypeInit]++
	})
	v := &wire.VersionReply{Version: min(b.opts.version(), in.(*wire.Init).Version)}
	if b.opts.Version != 0 {
		v.Version = b.opts.Version
	}
	if !b.opts.NoLimits {
		v.Extensions = append(v.Extensions, wire.Extension{Name: wire.ExtLimits, Data: "1"})
	}
	v.Extensions = append(v.Extensions, b.opts.Extensions...)
	if err := s.send(v); err != nil {
		return err
	}

	sem := make(chan struct{}, b.opts.workers())
	for {
		typ, payload, err := wire.ReadFrame(rw, serverMaxFrame)
		if err != nil {
			return cleanEOF(err)
		}
		sem <- struct{}{}
		b.stats.request(typ)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			var once sync.Once
			fin := func() { once.Do(b.stats.done) }
			defer fin()
			s.handle(typ, payload, fin)
		}()
		if b.opts.Serial {
			wg.Wait()
		}
		select {
		case <-s.done:
			return nil
		default:
		}
	}
}

func cleanEOF(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}

// drop closes the connection once.
func (s *session) drop() {
	s.once.Do(func() {
		close(s.done)
		_ = s.rw.Close()
	})
}

func (s *session) send(m wire.Message) error {
	buf, err := wire.Marshal(nil, m, 0)
	if err != nil {
		return err
	}
	return s.sendRaw(buf)
}

func (s *session) sendRaw(buf []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.rw.Write(buf)
	return err
}

func (s *session) status(id uint32, code wire.Status, msg string) {
	_ = s.send(&wire.StatusReply{Header: wire.Header{ID: id}, Code: code, Message: msg, Lang: "en"})
}

func (s *session) closeAll() {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	for k, h := range s.hs {
		if h.file != nil {
			_ = h.file.Close()
		}
		delete(s.hs, k)
	}
	s.b.stats.add(func(st *Stats) { st.OpenHandles = 0 })
}

// handle decodes and answers one request. fin is called just before the
// reply is written, so that in-flight statistics never count a request whose
// reply the client may already have seen.
func (s *session) handle(typ wire.Type, payload []byte, fin func()) {
	req, err := wire.Unmarshal(typ, payload, wire.Limits{})
	if err != nil {
		id, _ := wire.PeekID(payload)
		code := wire.StatusBadMessage
		if errors.Is(err, wire.ErrUnknownType) {
			code = wire.StatusOpUnsupported
		}
		s.status(id, code, err.Error())
		return
	}
	idr, ok := req.(wire.IDer)
	if !ok { // INIT or a reply type sent by the client
		s.drop()
		return
	}
	id := idr.RequestID()
	f, injected := s.b.faults.match(typ, s.pathOf(req))
	if injected {
		if f.Drop {
			s.drop()
			return
		}
		if f.Hang {
			<-s.done
			return
		}
		if f.Delay > 0 {
			t := time.NewTimer(f.Delay)
			select {
			case <-t.C:
			case <-s.done:
				t.Stop()
				return
			}
		}
		if f.HasStatus {
			fin()
			s.status(id, f.Status, "injected")
			return
		}
		if f.Oversize > 0 && typ == wire.TypeRead {
			_ = s.send(&wire.Data{Header: wire.Header{ID: id}, Data: make([]byte, f.Oversize)})
			return
		}
	}
	reply := s.dispatch(req, id, f)
	if reply != nil {
		if injected && f.WrongID != 0 {
			if r, ok := reply.(wire.IDer); ok {
				r.SetRequestID(id + f.WrongID)
			}
		}
		fin()
		_ = s.send(reply)
	}
}

func (s *session) pathOf(req wire.Message) string {
	switch m := req.(type) {
	case *wire.Open:
		return m.Path
	case *wire.PathRequest:
		return m.Path
	case *wire.Read:
		return s.handlePath(m.Handle)
	case *wire.Close:
		return s.handlePath(m.Handle)
	case *wire.HandleRequest:
		return s.handlePath(m.Handle)
	}
	return ""
}

func (s *session) handlePath(h string) string {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	if hd := s.hs[h]; hd != nil {
		return hd.path
	}
	return ""
}

func statusFor(err error) (wire.Status, string) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return wire.StatusNoSuchFile, "no such file"
	case errors.Is(err, fs.ErrPermission):
		return wire.StatusPermissionDenied, "permission denied"
	}
	return wire.StatusFailure, err.Error()
}

func (s *session) fail(id uint32, err error) wire.Message {
	code, msg := statusFor(err)
	return &wire.StatusReply{Header: wire.Header{ID: id}, Code: code, Message: msg, Lang: "en"}
}

func (s *session) dispatch(req wire.Message, id uint32, f Fault) wire.Message {
	hdr := wire.Header{ID: id}
	switch m := req.(type) {
	case *wire.PathRequest:
		return s.pathOp(m, hdr)
	case *wire.HandleRequest:
		return s.handleOp(m, hdr)
	case *wire.Open:
		return s.open(m, hdr)
	case *wire.Close:
		return s.close(m, hdr)
	case *wire.Read:
		return s.read(m, hdr, f)
	case *wire.Extended:
		if m.Name == wire.ExtLimits && !s.b.opts.NoLimits {
			l := s.b.opts.limits()
			return &wire.ExtendedReply{Header: hdr, Data: l.AppendTo(nil)}
		}
		return &wire.StatusReply{Header: hdr, Code: wire.StatusOpUnsupported, Message: "unsupported extension", Lang: "en"}
	}
	return &wire.StatusReply{Header: hdr, Code: wire.StatusOpUnsupported, Message: "unsupported", Lang: "en"}
}

// fsPath maps an SFTP path to an [io/fs] name. Relative paths are relative to
// "/". ".." cannot climb above the root.
func fsPath(p string) string {
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		return "."
	}
	return p
}

func (s *session) pathOp(m *wire.PathRequest, hdr wire.Header) wire.Message {
	switch m.Kind {
	case wire.TypeRealPath:
		abs := s.realPath(m.Path)
		return &wire.NameReply{Header: hdr, Entries: []wire.NameEntry{{Filename: abs, Longname: abs}}}
	case wire.TypeStat:
		fi, err := fs.Stat(s.b.root, fsPath(m.Path))
		if err != nil {
			return s.fail(hdr.ID, err)
		}
		return &wire.AttrsReply{Header: hdr, Attrs: attrsOf(fi)}
	case wire.TypeLStat:
		fi, err := fs.Lstat(s.b.root, fsPath(m.Path))
		if err != nil {
			return s.fail(hdr.ID, err)
		}
		return &wire.AttrsReply{Header: hdr, Attrs: attrsOf(fi)}
	case wire.TypeReadLink:
		t, err := fs.ReadLink(s.b.root, fsPath(m.Path))
		if err != nil {
			return s.fail(hdr.ID, err)
		}
		return &wire.NameReply{Header: hdr, Entries: []wire.NameEntry{{Filename: t, Longname: t}}}
	case wire.TypeOpenDir:
		return s.openDir(m, hdr)
	}
	return &wire.StatusReply{Header: hdr, Code: wire.StatusOpUnsupported, Message: "unsupported", Lang: "en"}
}

// realPath cleans p and resolves symbolic links in the components that
// exist; components that do not exist are kept as given.
func (s *session) realPath(p string) string {
	parts := strings.Split(path.Clean("/"+p), "/")[1:]
	var out []string
	for hops := 0; len(parts) > 0; {
		c := parts[0]
		parts = parts[1:]
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		cand := append(slices.Clone(out), c)
		name := strings.Join(cand, "/")
		if fi, err := fs.Lstat(s.b.root, name); err == nil && fi.Mode()&fs.ModeSymlink != 0 && hops < maxLinkHops {
			t, err := fs.ReadLink(s.b.root, name)
			if err == nil {
				hops++
				if strings.HasPrefix(t, "/") {
					out = nil
				}
				parts = append(strings.Split(t, "/"), parts...)
				continue
			}
		}
		out = cand
	}
	return "/" + strings.Join(out, "/")
}

func (s *session) newHandle(h *handle) (string, bool) {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	if m := s.b.opts.MaxHandles; m > 0 && len(s.hs) >= m {
		return "", false
	}
	s.b.mu.Lock()
	s.b.nextID++
	id := "h" + strconv.FormatUint(s.b.nextID, 10)
	s.b.mu.Unlock()
	s.hs[id] = h
	s.b.stats.add(func(st *Stats) {
		st.OpenHandles++
		st.MaxHandles = max(st.MaxHandles, st.OpenHandles)
	})
	return id, true
}

func (s *session) lookup(h string) *handle {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	return s.hs[h]
}

func (s *session) open(m *wire.Open, hdr wire.Header) wire.Message {
	if m.Flags != wire.FlagRead {
		return &wire.StatusReply{Header: hdr, Code: wire.StatusPermissionDenied, Message: "read-only server", Lang: "en"}
	}
	name := fsPath(m.Path)
	f, err := s.b.root.Open(name)
	if err != nil {
		return s.fail(hdr.ID, err)
	}
	fi, err := f.Stat()
	if err == nil && fi.IsDir() {
		err = errors.New("is a directory")
	}
	if err != nil {
		_ = f.Close()
		return s.fail(hdr.ID, err)
	}
	id, ok := s.newHandle(&handle{path: m.Path, file: f})
	if !ok {
		_ = f.Close()
		return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "too many open handles", Lang: "en"}
	}
	return &wire.HandleReply{Header: hdr, Handle: id}
}

func (s *session) openDir(m *wire.PathRequest, hdr wire.Header) wire.Message {
	name := fsPath(m.Path)
	des, err := fs.ReadDir(s.b.root, name)
	if err != nil {
		return s.fail(hdr.ID, err)
	}
	var entries []wire.NameEntry
	if !s.b.opts.NoDots {
		for _, d := range []string{".", ".."} {
			fi, err := fs.Stat(s.b.root, name)
			if err != nil {
				return s.fail(hdr.ID, err)
			}
			entries = append(entries, s.entry(d, fi))
		}
	}
	for _, de := range des {
		fi, err := de.Info()
		if err != nil {
			continue
		}
		entries = append(entries, s.entry(de.Name(), fi))
	}
	id, ok := s.newHandle(&handle{path: m.Path, dir: true, entries: entries})
	if !ok {
		return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "too many open handles", Lang: "en"}
	}
	return &wire.HandleReply{Header: hdr, Handle: id}
}

func (s *session) entry(name string, fi fs.FileInfo) wire.NameEntry {
	e := wire.NameEntry{Filename: name, Longname: longname(name, fi)}
	if !s.b.opts.NoAttrs {
		e.Attrs = attrsOf(fi)
	}
	return e
}

func (s *session) handleOp(m *wire.HandleRequest, hdr wire.Header) wire.Message {
	h := s.lookup(m.Handle)
	if h == nil {
		return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "bad handle", Lang: "en"}
	}
	switch m.Kind {
	case wire.TypeFStat:
		if h.dir {
			return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "directory handle", Lang: "en"}
		}
		fi, err := h.file.Stat()
		if err != nil {
			return s.fail(hdr.ID, err)
		}
		return &wire.AttrsReply{Header: hdr, Attrs: attrsOf(fi)}
	case wire.TypeReadDir:
		if !h.dir {
			return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "not a directory handle", Lang: "en"}
		}
		s.hmu.Lock()
		defer s.hmu.Unlock()
		if h.pos >= len(h.entries) {
			return &wire.StatusReply{Header: hdr, Code: wire.StatusEOF, Message: "EOF", Lang: "en"}
		}
		end := min(h.pos+s.b.opts.dirPage(), len(h.entries))
		page := slices.Clone(h.entries[h.pos:end])
		h.pos = end
		if f, ok := s.b.faults.match(wire.TypeName, h.path); ok && len(f.Names) > 0 {
			page = page[:0]
			for _, n := range f.Names {
				page = append(page, wire.NameEntry{Filename: n, Longname: n})
			}
		}
		return &wire.NameReply{Header: hdr, Entries: page}
	}
	return &wire.StatusReply{Header: hdr, Code: wire.StatusOpUnsupported, Message: "unsupported", Lang: "en"}
}

func (s *session) close(m *wire.Close, hdr wire.Header) wire.Message {
	s.hmu.Lock()
	h := s.hs[m.Handle]
	delete(s.hs, m.Handle)
	s.hmu.Unlock()
	if h == nil {
		return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "bad handle", Lang: "en"}
	}
	if h.file != nil {
		_ = h.file.Close()
	}
	s.b.stats.add(func(st *Stats) { st.OpenHandles-- })
	return &wire.StatusReply{Header: hdr, Code: wire.StatusOK, Message: "OK", Lang: "en"}
}

func (s *session) read(m *wire.Read, hdr wire.Header, f Fault) wire.Message {
	h := s.lookup(m.Handle)
	if h == nil || h.dir {
		return &wire.StatusReply{Header: hdr, Code: wire.StatusFailure, Message: "bad handle", Lang: "en"}
	}
	n := min(int(min(m.Len, 1<<30)), s.b.opts.maxRead())
	if f.ShortRead > 0 {
		n = min(n, f.ShortRead)
	}
	if fi, err := h.file.Stat(); err == nil && int64(min(m.Offset, 1<<62)) >= fi.Size() { //nolint:gosec // clamped
		return &wire.StatusReply{Header: hdr, Code: wire.StatusEOF, Message: "EOF", Lang: "en"}
	}
	buf := make([]byte, n)
	var got int
	var err error
	if ra, ok := h.file.(io.ReaderAt); ok {
		got, err = ra.ReadAt(buf, int64(min(m.Offset, 1<<62))) //nolint:gosec // clamped
	} else {
		err = errors.New("file does not support ReadAt")
	}
	if got == 0 && n > 0 {
		if err == nil || errors.Is(err, io.EOF) {
			return &wire.StatusReply{Header: hdr, Code: wire.StatusEOF, Message: "EOF", Lang: "en"}
		}
		return s.fail(hdr.ID, err)
	}
	s.b.stats.add(func(st *Stats) { st.BytesRead += int64(got) })
	return &wire.Data{Header: hdr, Data: buf[:got]}
}

func attrsOf(fi fs.FileInfo) wire.Attrs {
	a := wire.Attrs{
		Flags: wire.AttrSize | wire.AttrUIDGID | wire.AttrPermissions | wire.AttrACModTime,
		UID:   1000, GID: 100,
		Perm: uint32(fi.Mode().Perm()),
	}
	if fi.Mode().IsRegular() {
		a.Size = uint64(max(fi.Size(), 0)) //nolint:gosec // clamped
	}
	switch m := fi.Mode(); {
	case m&fs.ModeSymlink != 0:
		a.Perm |= wire.ModeSymlink
		a.Size = uint64(max(fi.Size(), 0)) //nolint:gosec // clamped
	case m.IsDir():
		a.Perm |= wire.ModeDir
	case m.IsRegular():
		a.Perm |= wire.ModeRegular
	case m&fs.ModeNamedPipe != 0:
		a.Perm |= wire.ModeFIFO
	case m&fs.ModeSocket != 0:
		a.Perm |= wire.ModeSocket
	case m&fs.ModeCharDevice != 0:
		a.Perm |= wire.ModeChar
	default:
		a.Perm |= wire.ModeBlock
	}
	if t := fi.ModTime().Unix(); t > 0 && t < 1<<32 {
		a.ATime, a.MTime = uint32(t), uint32(t) //nolint:gosec // range checked
	}
	return a
}

func longname(name string, fi fs.FileInfo) string {
	return fmt.Sprintf("%s 1 user group %8d %s %s", fi.Mode().String(), fi.Size(),
		fi.ModTime().UTC().Format("Jan _2 15:04"), name)
}
