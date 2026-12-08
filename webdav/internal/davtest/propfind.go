package davtest

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	nsDAV = "DAV:"
	nsOC  = "http://owncloud.org/ns"

	errFiniteDepth = `<?xml version="1.0" encoding="utf-8"?>` + "\n" +
		`<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>`
	maxBody = 1 << 20
)

type qname struct{ space, local string }

type propfindMode int

const (
	modeAllprop propfindMode = iota
	modePropname
	modeProp
)

// parsePropfind reads a PROPFIND body. An empty body means allprop
// (RFC 4918 §9.1).
func parsePropfind(body []byte) (propfindMode, []qname, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return modeAllprop, nil, nil
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	mode := modeAllprop
	var names []qname
	depth := 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 1 && (t.Name != xml.Name{Space: nsDAV, Local: "propfind"}):
				return 0, nil, errors.New("root is not DAV:propfind")
			case depth == 2 && t.Name.Space == nsDAV && t.Name.Local == "propname":
				mode = modePropname
			case depth == 2 && t.Name.Space == nsDAV && t.Name.Local == "prop":
				mode = modeProp
			case depth == 3 && mode == modeProp:
				names = append(names, qname{t.Name.Space, t.Name.Local})
			}
		case xml.EndElement:
			depth--
		}
	}
	if depth != 0 {
		return 0, nil, errors.New("unbalanced XML")
	}
	return mode, names, nil
}

// entry is a resource as seen by property rendering.
type entry struct {
	name string
	info fs.FileInfo
	dir  bool
	etag string
	size int64
}

func (s *Server) newEntry(name string, info fs.FileInfo) *entry {
	e := &entry{name: name, info: info, dir: info.IsDir(), size: info.Size()}
	if e.dir {
		e.etag = s.dirETag(name)
		return e
	}
	data, err := fs.ReadFile(s.root, name)
	if err == nil {
		e.size = int64(len(data))
		e.etag = s.fileETag(data, info)
	}
	return e
}

// propValue returns the serialized element for a live property.
func (s *Server) propValue(n qname, e *entry) (string, bool) {
	switch {
	case n.space == nsDAV:
		switch n.local {
		case "resourcetype":
			if e.dir {
				return "<D:resourcetype><D:collection/></D:resourcetype>", true
			}
			return "<D:resourcetype/>", true
		case "getcontentlength":
			if !e.dir {
				return "<D:getcontentlength>" + strconv.FormatInt(e.size, 10) + "</D:getcontentlength>", true
			}
		case "getlastmodified":
			if t := e.info.ModTime(); !t.IsZero() {
				return "<D:getlastmodified>" + t.UTC().Format(http.TimeFormat) + "</D:getlastmodified>", true
			}
		case "getetag":
			if e.etag != "" {
				return "<D:getetag>" + esc(e.etag) + "</D:getetag>", true
			}
		case "getcontenttype":
			return "<D:getcontenttype>" + esc(contentType(e.name, e.dir)) + "</D:getcontenttype>", true
		case "displayname":
			base := e.name
			if i := strings.LastIndexByte(base, '/'); i >= 0 {
				base = base[i+1:]
			}
			if base == "." {
				base = ""
			}
			return "<D:displayname>" + esc(base) + "</D:displayname>", true
		case "supported-report-set":
			if !e.dir {
				break
			}
			v := "<D:supported-report-set>"
			if !s.opts.NoSync {
				v += "<D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report>"
			}
			return v + "</D:supported-report-set>", true
		case "sync-token":
			if e.dir && !s.opts.NoSync {
				return "<D:sync-token>" + syncToken(s.rev) + "</D:sync-token>", true
			}
		}
	case n.space == nsOC && s.opts.OC:
		switch n.local {
		case "fileid":
			h := fnv.New64a()
			_, _ = h.Write([]byte(e.name))
			return fmt.Sprintf("<oc:fileid>%016x</oc:fileid>", h.Sum64()), true
		case "size":
			return "<oc:size>" + strconv.FormatInt(e.size, 10) + "</oc:size>", true
		}
	}
	return "", false
}

var allprop = []qname{
	{nsDAV, "resourcetype"}, {nsDAV, "getcontentlength"}, {nsDAV, "getlastmodified"},
	{nsDAV, "getetag"}, {nsDAV, "getcontenttype"}, {nsDAV, "displayname"},
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// elemName writes an empty element for n, declaring a namespace when n is
// not one of the prefixes bound on the root.
func elemName(n qname) string {
	switch n.space {
	case nsDAV:
		return "<D:" + n.local + "/>"
	case nsOC:
		return "<oc:" + n.local + "/>"
	}
	if !validLocal(n.local) {
		return ""
	}
	return "<x:" + n.local + ` xmlns:x="` + esc(n.space) + `"/>`
}

func validLocal(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		ok := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && (r >= '0' && r <= '9' || r == '-' || r == '.')
		if !ok {
			return false
		}
	}
	return true
}

// responseXML renders one DAV:response for e.
func (s *Server) responseXML(e *entry, mode propfindMode, names []qname, minimal bool) string {
	var okP, missing strings.Builder
	switch mode {
	case modePropname:
		for _, n := range allprop {
			if _, ok := s.propValue(n, e); ok {
				okP.WriteString(elemName(n))
			}
		}
	default:
		list := names
		if mode == modeAllprop {
			list = allprop
		}
		for _, n := range list {
			if v, ok := s.propValue(n, e); ok {
				okP.WriteString(v)
			} else if mode == modeProp {
				missing.WriteString(elemName(n))
			}
		}
	}
	var b strings.Builder
	b.WriteString("<D:response><D:href>" + esc(s.href(e.name, e.dir)) + "</D:href>")
	if okP.Len() > 0 || missing.Len() == 0 {
		b.WriteString("<D:propstat><D:prop>" + okP.String() + "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
	}
	if missing.Len() > 0 && !minimal {
		b.WriteString("<D:propstat><D:prop>" + missing.String() + "</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>")
	}
	b.WriteString("</D:response>")
	return b.String()
}

const multistatusOpen = `<?xml version="1.0" encoding="utf-8"?>` + "\n" +
	`<D:multistatus xmlns:D="DAV:" xmlns:oc="http://owncloud.org/ns">`

// propfind answers PROPFIND with Depth 0 or 1. The read lock is held.
func (s *Server) propfind(r *http.Request, name string, info fs.FileInfo) *reply {
	depth := r.Header.Get("Depth")
	if depth == "" || strings.EqualFold(depth, "infinity") {
		rp := xmlReply(http.StatusForbidden, errFiniteDepth)
		return rp
	}
	if depth != "0" && depth != "1" {
		return textReply(http.StatusBadRequest, "bad Depth header")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		return textReply(http.StatusBadRequest, "unreadable body")
	}
	mode, names, err := parsePropfind(body)
	if err != nil {
		return textReply(http.StatusBadRequest, "bad PROPFIND body: "+err.Error())
	}
	minimal := hasToken(r.Header.Get("Prefer"), "return=minimal")

	var b strings.Builder
	b.WriteString(multistatusOpen)
	b.WriteString(s.responseXML(s.newEntry(name, info), mode, names, minimal))
	if depth == "1" && info.IsDir() {
		kids, _ := fs.ReadDir(s.root, name)
		for _, k := range kids {
			ki, err := k.Info()
			if err != nil {
				continue
			}
			child := k.Name()
			if name != "." {
				child = name + "/" + child
			}
			b.WriteString(s.responseXML(s.newEntry(child, ki), mode, names, minimal))
		}
	}
	b.WriteString("</D:multistatus>")
	rp := xmlReply(http.StatusMultiStatus, b.String())
	if minimal {
		rp.header.Set("Preference-Applied", "return=minimal")
	}
	return rp
}

// syncToken formats the token for a revision.
func syncToken(rev int) string { return "urn:davtest:sync:" + strconv.Itoa(rev) }

// parseSyncToken returns the revision named by tok.
func parseSyncToken(tok string) (int, bool) {
	rest, ok := strings.CutPrefix(tok, "urn:davtest:sync:")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 0
}

type syncRequest struct {
	token string
	level string
	names []qname
}

func parseSyncRequest(body []byte) (*syncRequest, error) {
	d := xml.NewDecoder(bytes.NewReader(body))
	req := &syncRequest{}
	depth := 0
	var cur string
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 1 && t.Name != (xml.Name{Space: nsDAV, Local: "sync-collection"}):
				return nil, errUnsupportedReport
			case depth == 2:
				cur = t.Name.Local
			case depth == 3 && cur == "prop":
				req.names = append(req.names, qname{t.Name.Space, t.Name.Local})
			}
		case xml.CharData:
			if depth == 2 {
				switch cur {
				case "sync-token":
					req.token += string(t)
				case "sync-level":
					req.level += string(t)
				}
			}
		case xml.EndElement:
			depth--
		}
	}
	if depth != 0 {
		return nil, errors.New("unbalanced XML")
	}
	req.token = strings.TrimSpace(req.token)
	req.level = strings.TrimSpace(req.level)
	return req, nil
}

var errUnsupportedReport = errors.New("unsupported report")

const (
	errSupportedReport = `<?xml version="1.0" encoding="utf-8"?>` + "\n" +
		`<D:error xmlns:D="DAV:"><D:supported-report/></D:error>`
	errValidSyncToken = `<?xml version="1.0" encoding="utf-8"?>` + "\n" +
		`<D:error xmlns:D="DAV:"><D:valid-sync-token/></D:error>`
)

// report answers the sync-collection REPORT (RFC 6578). The read lock is
// held.
func (s *Server) report(r *http.Request, name string, info fs.FileInfo, f *Fault) *reply {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		return textReply(http.StatusBadRequest, "unreadable body")
	}
	req, err := parseSyncRequest(body)
	switch {
	case errors.Is(err, errUnsupportedReport) || s.opts.NoSync:
		return xmlReply(http.StatusForbidden, errSupportedReport)
	case err != nil:
		return textReply(http.StatusBadRequest, "bad REPORT body: "+err.Error())
	case req.level != "1":
		return xmlReply(http.StatusForbidden, `<?xml version="1.0" encoding="utf-8"?>`+"\n"+
			`<D:error xmlns:D="DAV:"><D:sync-traversal-supported/></D:error>`)
	case !info.IsDir():
		return textReply(http.StatusForbidden, "not a collection")
	}
	since := 0
	if req.token != "" {
		n, ok := parseSyncToken(req.token)
		if !ok || n > s.rev || (f != nil && f.Kind == FaultExpireSyncToken) {
			return xmlReply(http.StatusForbidden, errValidSyncToken)
		}
		since = n
	} else if f != nil && f.Kind == FaultExpireSyncToken {
		return xmlReply(http.StatusForbidden, errValidSyncToken)
	}
	names := req.names
	if len(names) == 0 {
		names = allprop
	}

	// Latest change per direct child since the token, in revision order.
	latest := map[string]change{}
	for _, c := range s.log {
		if c.rev <= since || parentOf(c.path) != name {
			continue
		}
		latest[c.path] = c
	}
	changes := make([]change, 0, len(latest))
	for _, c := range latest {
		if since == 0 && c.removed {
			continue // the initial sync lists only what exists
		}
		changes = append(changes, c)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].rev < changes[j].rev })
	token, truncated := s.rev, false
	if lim := s.opts.SyncLimit; lim > 0 && len(changes) > lim {
		changes = changes[:lim]
		token, truncated = changes[lim-1].rev, true
	}

	var b strings.Builder
	b.WriteString(multistatusOpen)
	for _, c := range changes {
		if c.removed {
			b.WriteString("<D:response><D:href>" + esc(s.href(c.path, false)) +
				"</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>")
			continue
		}
		ci, err := fs.Stat(s.root, c.path)
		if err != nil {
			continue
		}
		b.WriteString(s.responseXML(s.newEntry(c.path, ci), modeProp, names, true))
	}
	if truncated {
		b.WriteString("<D:response><D:href>" + esc(s.href(name, true)) + "</D:href>" +
			"<D:status>HTTP/1.1 507 Insufficient Storage</D:status>" +
			"<D:error><D:number-of-matches-within-limits/></D:error></D:response>")
	}
	b.WriteString("<D:sync-token>" + syncToken(token) + "</D:sync-token></D:multistatus>")
	return xmlReply(http.StatusMultiStatus, b.String())
}

// parentOf returns the parent of an fs name, "." for top-level names.
func parentOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return "."
}
