package upnptest

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

// Node is one object of the fake content directory.
type Node struct {
	// ID is the object ID. Empty IDs are filled in by [New].
	ID string

	// Title is dc:title.
	Title string

	// Class is upnp:class; [New] fills in a default.
	Class string

	// Container makes the node a container.
	Container bool

	// Children of a container, in server order.
	Children []*Node

	// Content is the media of an item.
	Content []byte

	// MIME is the content format; default from the ResPath extension.
	MIME string

	// ResPath is the URL path of the media; default "/media/<n>.<ext>".
	ResPath string

	// ResURL, when set, replaces the res URL verbatim.
	ResURL string

	// RawRes, when set, replaces all <res> elements of the item.
	RawRes string

	// AlbumArtURI becomes upnp:albumArtURI when set.
	AlbumArtURI string

	// ArtContent is served at the path of AlbumArtURI, which must be under
	// "/art/" (a relative URL, or an absolute one on any host, since a test
	// transport ignores the host). ArtMIME is its Content-Type.
	ArtContent []byte
	ArtMIME    string

	// NoSize leaves out res@size.
	NoSize bool

	// Artist, Album, Date, Duration, TrackNumber, ObjectUpdateID and
	// ContainerUpdateID become the matching properties when set.
	Artist            string
	Album             string
	Date              string
	Duration          string
	TrackNumber       int
	ObjectUpdateID    string
	ContainerUpdateID string

	parent *Node
}

// Server is a running fake MediaServer. Set the quirk fields before the
// client sends requests, or under Lock.
type Server struct {
	*httptest.Server

	// UDN is the device UDN.
	UDN string

	// DescPath and ControlPath are the description and control URL paths.
	// ControlPath may also be an absolute URL, which is written into the
	// description verbatim; the server answers on the path of that URL.
	DescPath    string
	ControlPath string

	// FirstControl, when set, adds a ContentDirectory service with this
	// control URL before the real one in the description.
	FirstControl string

	// URLBase, when set, is written into the description as <URLBase>.
	URLBase string

	// ServiceType is the advertised ContentDirectory type.
	ServiceType string

	// SystemUpdateID is returned by Browse and GetSystemUpdateID.
	SystemUpdateID atomic.Uint32

	mu    sync.Mutex
	root  *Node
	byID  map[string]*Node
	media map[string]*Node
	art   map[string]*Node

	// Quirks, guarded by Lock.

	// IgnoreCount returns every child regardless of RequestedCount.
	IgnoreCount bool

	// ZeroTotal reports TotalMatches 0.
	ZeroTotal bool

	// RepeatPages answers every StartingIndex with the first page.
	RepeatPages bool

	// Fault200 answers Browse faults with HTTP 200.
	Fault200 bool

	// EmptyEnvelope answers Browse with an envelope without a response.
	EmptyEnvelope bool

	// NoRanges ignores Range headers on media and sends the whole body.
	NoRanges bool

	// BadContentRange sends a 206 whose Content-Range starts one byte late.
	BadContentRange bool

	// NoContentLength streams media without Content-Length or ranges.
	NoContentLength bool

	// RejectHead answers HEAD on media with 405.
	RejectHead bool

	// RejectFilter answers Browse with fault 402 unless Filter is "*".
	RejectFilter bool

	// SortCaps is the GetSortCapabilities answer.
	SortCaps string

	// RawResult, when set, is sent as the Browse Result verbatim.
	RawResult string

	// ArtNoLength streams album art without Content-Length.
	ArtNoLength bool

	// ArtStall, when positive, pauses an album art response for this long
	// after half the body, unless the request ends first.
	ArtStall time.Duration

	// MediaStall, when positive, makes a media GET answer with
	// Content-Length, send half the body, flush, and pause for this long
	// (unless the request ends first) before the rest. Ranges are ignored.
	MediaStall time.Duration

	// Delay is slept before every control response.
	Delay time.Duration

	// PageCap, when positive, limits the objects of one Browse page,
	// whatever RequestedCount says.
	PageCap int

	browses atomic.Int64
	gets    atomic.Int64
	artGets atomic.Int64
	lastArg map[string]string
}

// New starts a server for the tree under root, which must be a container.
// IDs left empty become "0" for the root and sequence numbers otherwise.
func New(root *Node) *Server { return NewOn(root, nil) }

// NewOn is like [New] but serves on ln instead of a loopback socket when ln is
// not nil. A test that runs inside a [testing/synctest] bubble passes an
// in-memory listener.
func NewOn(root *Node, ln net.Listener) *Server {
	s := &Server{
		UDN:         "uuid:00000000-1111-2222-3333-444444444444",
		DescPath:    "/rootDesc.xml",
		ControlPath: "/ctl/ContentDir",
		ServiceType: "urn:schemas-upnp-org:service:ContentDirectory:1",
		root:        root,
		byID:        map[string]*Node{},
		media:       map[string]*Node{},
		art:         map[string]*Node{},
	}
	if root.ID == "" {
		root.ID = "0"
	}
	root.Container = true
	n := 0
	var walk func(p *Node)
	walk = func(p *Node) {
		s.byID[p.ID] = p
		s.addArt(p)
		if p.Class == "" {
			if p.Container {
				p.Class = "object.container.storageFolder"
			} else {
				p.Class = "object.item.audioItem.musicTrack"
			}
		}
		if !p.Container {
			if p.ResPath == "" {
				n++
				p.ResPath = fmt.Sprintf("/media/%d%s", n, extOf(p))
			}
			if p.MIME == "" {
				p.MIME = mime.TypeByExtension(path.Ext(p.ResPath))
				if p.MIME == "" {
					p.MIME = "application/octet-stream"
				}
			}
			s.media[p.ResPath] = p
		}
		for _, c := range p.Children {
			if c.ID == "" {
				n++
				c.ID = strconv.Itoa(n)
			}
			c.parent = p
			walk(c)
		}
	}
	walk(root)
	s.SystemUpdateID.Store(1)
	if ln == nil {
		s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
		return s
	}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	_ = s.Listener.Close()
	s.Listener = ln
	s.Start()
	return s
}

// addArt serves n.ArtContent at the path of n.AlbumArtURI.
func (s *Server) addArt(n *Node) {
	if n.ArtContent == nil || n.AlbumArtURI == "" {
		return
	}
	if u, err := url.Parse(n.AlbumArtURI); err == nil {
		s.art[u.Path] = n
	}
}

func extOf(n *Node) string {
	switch n.MIME {
	case "audio/flac", "audio/x-flac":
		return ".flac"
	case "":
		return ".mp3"
	}
	return ".bin"
}

// FromFS builds a [Node] tree from fsys: directories become containers,
// files items with their bytes as content.
func FromFS(fsys fs.FS) (*Node, error) {
	var build func(dir string, n *Node) error
	build = func(dir string, n *Node) error {
		ents, err := fs.ReadDir(fsys, dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			p := path.Join(dir, e.Name())
			c := &Node{Title: e.Name(), Container: e.IsDir()}
			if e.IsDir() {
				if err := build(p, c); err != nil {
					return err
				}
			} else {
				b, err := fs.ReadFile(fsys, p)
				if err != nil {
					return err
				}
				c.Content = b
				c.Title = strings.TrimSuffix(e.Name(), path.Ext(e.Name()))
				c.ResPath = "/media/" + strings.ReplaceAll(p, "/", "_")
			}
			n.Children = append(n.Children, c)
		}
		return nil
	}
	root := &Node{Container: true}
	return root, build(".", root)
}

// Lock locks the quirk fields and the tree.
func (s *Server) Lock() { s.mu.Lock() }

// Unlock unlocks what [Server.Lock] locked.
func (s *Server) Unlock() { s.mu.Unlock() }

// DescURL returns the absolute description URL.
func (s *Server) DescURL() string { return s.URL + s.DescPath }

// Browses returns the number of Browse calls so far.
func (s *Server) Browses() int64 { return s.browses.Load() }

// MediaGets returns the number of media GET requests so far.
func (s *Server) MediaGets() int64 { return s.gets.Load() }

// ArtGets returns the number of album art GET requests so far.
func (s *Server) ArtGets() int64 { return s.artGets.Load() }

// LastArgs returns the arguments of the last control request.
func (s *Server) LastArgs() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]string, len(s.lastArg))
	for k, v := range s.lastArg {
		m[k] = v
	}
	return m
}

// Add appends child to the container with id and bumps SystemUpdateID.
func (s *Server) Add(id string, child *Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.byID[id]
	if child.ID == "" {
		child.ID = fmt.Sprintf("added%d", len(s.byID))
	}
	if child.Class == "" {
		child.Class = "object.item.audioItem.musicTrack"
	}
	if !child.Container {
		if child.ResPath == "" {
			child.ResPath = "/media/" + child.ID + ".mp3"
		}
		if child.MIME == "" {
			child.MIME = "audio/mpeg"
		}
		s.media[child.ResPath] = child
	}
	s.addArt(child)
	child.parent = p
	p.Children = append(p.Children, child)
	s.byID[child.ID] = child
	s.SystemUpdateID.Add(1)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == s.DescPath && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		_, _ = io.WriteString(w, s.description())
	case r.URL.Path == s.controlPath() && r.Method == http.MethodPost:
		s.control(w, r)
	case strings.HasPrefix(r.URL.Path, "/media/"):
		s.serveMedia(w, r)
	case strings.HasPrefix(r.URL.Path, "/art/"):
		s.serveArt(w, r)
	default:
		http.NotFound(w, r)
	}
}

// controlPath returns the path the server answers control requests on.
func (s *Server) controlPath() string {
	if strings.Contains(s.ControlPath, "://") {
		if u, err := url.Parse(s.ControlPath); err == nil {
			return u.Path
		}
	}
	return s.ControlPath
}

func (s *Server) description() string {
	base := ""
	if s.URLBase != "" {
		base = "<URLBase>" + esc(s.URLBase) + "</URLBase>"
	}
	first := ""
	if s.FirstControl != "" {
		first = `<service><serviceType>` + s.ServiceType + `</serviceType><serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId><controlURL>` + esc(s.FirstControl) + `</controlURL></service>`
	}
	return `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 ` + base + `
 <device>
  <deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>
  <friendlyName>Fake Server</friendlyName>
  <manufacturer>Test</manufacturer>
  <modelName>Fake</modelName>
  <UDN>` + s.UDN + `</UDN>
  <serviceList>
   ` + first + `
   <service>
    <serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType>
    <serviceId>urn:upnp-org:serviceId:ConnectionManager</serviceId>
    <controlURL>/ctl/ConnectionMgr</controlURL>
    <eventSubURL>/evt/ConnectionMgr</eventSubURL>
    <SCPDURL>/ConnectionMgr.xml</SCPDURL>
   </service>
   <service>
    <serviceType>` + s.ServiceType + `</serviceType>
    <serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId>
    <controlURL>` + esc(s.ControlPath) + `</controlURL>
    <eventSubURL>/evt/ContentDir</eventSubURL>
    <SCPDURL>/ContentDir.xml</SCPDURL>
   </service>
  </serviceList>
 </device>
</root>`
}

// readArgs extracts the action name and its arguments from a request body.
func readArgs(r io.Reader) (string, map[string]string, error) {
	x := xmlx.NewReader(io.LimitReader(r, 1<<20), xmlx.Limits{}, false)
	action := ""
	args := map[string]string{}
	for {
		tok, err := x.Token()
		if errors.Is(err, io.EOF) {
			return action, args, nil
		}
		if err != nil {
			return "", nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch x.Depth() {
		case 3:
			action = se.Name.Local
		case 4:
			v, err := x.Text(1 << 16)
			if err != nil {
				return "", nil, err
			}
			args[se.Name.Local] = v
		}
	}
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	action, args, err := readArgs(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	soapAction := strings.Trim(r.Header.Get("Soapaction"), `"`)
	s.mu.Lock()
	s.lastArg = args
	delay := s.Delay
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if soapAction != s.ServiceType+"#"+action {
		s.fault(w, 401, "Invalid Action", false)
		return
	}
	switch action {
	case "Browse":
		s.browse(w, args)
	case "GetSystemUpdateID":
		s.respond(w, action, [][2]string{{"Id", strconv.FormatUint(uint64(s.SystemUpdateID.Load()), 10)}})
	case "GetSortCapabilities":
		s.mu.Lock()
		caps := s.SortCaps
		s.mu.Unlock()
		s.respond(w, action, [][2]string{{"SortCaps", caps}})
	default:
		s.fault(w, 401, "Invalid Action", false)
	}
}

func (s *Server) respond(w http.ResponseWriter, action string, out [][2]string) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&b, `<u:%sResponse xmlns:u="%s">`, action, s.ServiceType)
	for _, kv := range out {
		b.WriteString("<" + kv[0] + ">")
		_ = xml.EscapeText(&b, []byte(kv[1]))
		b.WriteString("</" + kv[0] + ">")
	}
	fmt.Fprintf(&b, `</u:%sResponse></s:Body></s:Envelope>`, action)
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	_, _ = w.Write(b.Bytes())
}

func (s *Server) fault(w http.ResponseWriter, code int, desc string, ok200 bool) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	if !ok200 {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, code, desc)
}

func (s *Server) browse(w http.ResponseWriter, args map[string]string) {
	s.browses.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.EmptyEnvelope {
		_, _ = io.WriteString(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body/></s:Envelope>`)
		return
	}
	if s.RejectFilter && args["Filter"] != "*" {
		s.fault(w, 402, "Invalid Args", s.Fault200)
		return
	}
	n := s.byID[args["ObjectID"]]
	if n == nil {
		s.fault(w, 701, "No such object", s.Fault200)
		return
	}
	start, err1 := strconv.Atoi(args["StartingIndex"])
	count, err2 := strconv.Atoi(args["RequestedCount"])
	if err1 != nil || err2 != nil || start < 0 || count < 0 {
		s.fault(w, 402, "Invalid Args", s.Fault200)
		return
	}
	var objs []*Node
	total := 1
	switch args["BrowseFlag"] {
	case "BrowseMetadata":
		objs = []*Node{n}
	case "BrowseDirectChildren":
		kids := n.Children
		total = len(kids)
		if s.RepeatPages {
			start = 0
		}
		if start > len(kids) {
			start = len(kids)
		}
		end := len(kids)
		if count > 0 && !s.IgnoreCount && start+count < end {
			end = start + count
		}
		if s.IgnoreCount {
			start = 0
		}
		if s.PageCap > 0 && end-start > s.PageCap {
			end = start + s.PageCap
		}
		objs = kids[start:end]
	default:
		s.fault(w, 402, "Invalid Args", s.Fault200)
		return
	}
	if s.ZeroTotal {
		total = 0
	}
	result := s.RawResult
	switch {
	case result != "" && start > 0:
		objs, result = nil, s.didl(nil) // the raw page is the only one
	case result == "":
		result = s.didl(objs)
	}
	s.respond(w, "Browse", [][2]string{
		{"Result", result},
		{"NumberReturned", strconv.Itoa(len(objs))},
		{"TotalMatches", strconv.Itoa(total)},
		{"UpdateID", strconv.FormatUint(uint64(s.SystemUpdateID.Load()), 10)},
	})
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (s *Server) didl(objs []*Node) string {
	var b strings.Builder
	b.WriteString(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">`)
	for _, n := range objs {
		parent := "-1"
		if n.parent != nil {
			parent = n.parent.ID
		}
		tag := "item"
		if n.Container {
			tag = "container"
		}
		fmt.Fprintf(&b, `<%s id="%s" parentID="%s" restricted="1"`, tag, esc(n.ID), esc(parent))
		if n.Container {
			fmt.Fprintf(&b, ` childCount="%d"`, len(n.Children))
		}
		b.WriteString(">")
		fmt.Fprintf(&b, `<dc:title>%s</dc:title><upnp:class>%s</upnp:class>`, esc(n.Title), esc(n.Class))
		for _, p := range []struct{ tag, v string }{
			{"upnp:artist", n.Artist}, {"upnp:album", n.Album}, {"upnp:albumArtURI", n.AlbumArtURI}, {"dc:date", n.Date},
			{"upnp:objectUpdateID", n.ObjectUpdateID}, {"upnp:containerUpdateID", n.ContainerUpdateID},
		} {
			if p.v != "" {
				fmt.Fprintf(&b, "<%s>%s</%s>", p.tag, esc(p.v), p.tag)
			}
		}
		if n.TrackNumber > 0 {
			fmt.Fprintf(&b, "<upnp:originalTrackNumber>%d</upnp:originalTrackNumber>", n.TrackNumber)
		}
		if !n.Container {
			switch {
			case n.RawRes != "":
				b.WriteString(n.RawRes)
			default:
				u := n.ResURL
				if u == "" {
					u = s.URL + n.ResPath
				}
				b.WriteString(`<res protocolInfo="http-get:*:` + esc(n.MIME) + `:*"`)
				if !n.NoSize {
					fmt.Fprintf(&b, ` size="%d"`, len(n.Content))
				}
				if n.Duration != "" {
					fmt.Fprintf(&b, ` duration="%s"`, esc(n.Duration))
				}
				b.WriteString(">" + esc(u) + "</res>")
			}
		}
		fmt.Fprintf(&b, "</%s>", tag)
	}
	b.WriteString("</DIDL-Lite>")
	return b.String()
}

func (s *Server) serveMedia(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	n := s.media[r.URL.Path]
	noRanges, badRange, noLen, rejectHead := s.NoRanges, s.BadContentRange, s.NoContentLength, s.RejectHead
	stall := s.MediaStall
	var content []byte
	var typ string
	if n != nil {
		content, typ = n.Content, n.MIME
	}
	s.mu.Unlock()
	if n == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodHead && rejectHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodGet {
		s.gets.Add(1)
	}
	w.Header().Set("Content-Type", typ)
	switch {
	case stall > 0:
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		if r.Method == http.MethodHead {
			return
		}
		half := len(content) / 2
		_, _ = w.Write(content[:half])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		t := time.NewTimer(stall)
		defer t.Stop()
		select {
		case <-t.C:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(content[half:])
	case noLen:
		if r.Method == http.MethodHead {
			return
		}
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush() // no Content-Length: chunked
		}
		_, _ = w.Write(content)
	case noRanges:
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(content)
	case badRange && r.Header.Get("Range") != "":
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 1-1/%d", len(content)))
		w.Header().Set("Content-Length", "1")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(content[1:2])
	default:
		w.Header().Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(content))
	}
}

func (s *Server) serveArt(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	n := s.art[r.URL.Path]
	noLen, stall := s.ArtNoLength, s.ArtStall
	s.mu.Unlock()
	if n == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		s.artGets.Add(1)
	}
	if n.ArtMIME != "" {
		w.Header().Set("Content-Type", n.ArtMIME)
	}
	if !noLen {
		w.Header().Set("Content-Length", strconv.Itoa(len(n.ArtContent)))
	}
	if r.Method == http.MethodHead {
		return
	}
	half := len(n.ArtContent) / 2
	_, _ = w.Write(n.ArtContent[:half])
	if stall > 0 {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		t := time.NewTimer(stall)
		defer t.Stop()
		select {
		case <-t.C:
		case <-r.Context().Done():
			return
		}
	}
	_, _ = w.Write(n.ArtContent[half:])
}
