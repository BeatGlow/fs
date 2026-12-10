// Package didl decodes DIDL-Lite, the XML format in which a ContentDirectory
// service returns objects (ContentDirectory:4, clause 2.2 and Annex B).
//
// Decode is a streaming token loop: it hands each <container> and <item> to
// a callback as soon as the element ends, so memory stays flat however many
// objects a page holds. Only the properties a file system and a music
// indexer need get their own fields; other properties of known namespaces go
// to Extra, capped. Everything comes from the server and is untrusted:
// property strings are cut at 4 KiB, and the caller bounds the bytes.
package didl

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

// Namespaces of DIDL-Lite properties.
const (
	NSDIDL = "urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/"
	NSUPnP = "urn:schemas-upnp-org:metadata-1-0/upnp/"
	NSDC   = "http://purl.org/dc/elements/1.1/"
	NSDLNA = "urn:schemas-dlna-org:metadata-1-0/"
)

// Limits.
const (
	// MaxProperty is the most bytes kept of one property value.
	MaxProperty = 4096
	// MaxExtra is the most keys kept in Object.Extra.
	MaxExtra = 64
	// MaxExtraValues is the most values kept per Extra key.
	MaxExtraValues = 8
	// MaxRes is the most res elements kept per object.
	MaxRes = 32
)

// ErrNotDIDL reports a document whose root element is not DIDL-Lite.
var ErrNotDIDL = errors.New("didl: document is not DIDL-Lite")

// Object is one container or item.
type Object struct {
	// Container is true for <container>, false for <item>.
	Container bool

	// ID is @id; ParentID is @parentID; RefID is @refID (items only).
	ID       string
	ParentID string
	RefID    string

	// Restricted is @restricted.
	Restricted bool

	// ChildCount is @childCount, or -1 when absent or not a number.
	ChildCount int

	// Title is dc:title; Class is upnp:class.
	Title string
	Class string

	// Creator is dc:creator; Date is dc:date as given.
	Creator string
	Date    string

	// Artist is the first upnp:artist without a role, or with the role
	// "Performer"; AlbumArtist is the first upnp:artist with the role
	// "AlbumArtist".
	Artist      string
	AlbumArtist string

	// Album is upnp:album; Genre is the first upnp:genre.
	Album string
	Genre string

	// TrackNumber is upnp:originalTrackNumber, or 0.
	TrackNumber int

	// AlbumArtURI is the first upnp:albumArtURI, unresolved.
	AlbumArtURI string

	// ObjectUpdateID is upnp:objectUpdateID; ContainerUpdateID is
	// upnp:containerUpdateID. Empty when absent.
	ObjectUpdateID    string
	ContainerUpdateID string

	// Res lists the resources in document order.
	Res []Res

	// Extra holds other properties by qualified name ("upnp:actor",
	// "dc:description"). Unknown namespaces are dropped.
	Extra map[string][]string
}

// Res is one <res> element.
type Res struct {
	// URL is the element text, trimmed and unresolved.
	URL string

	// ProtocolInfo is @protocolInfo.
	ProtocolInfo string

	// Size is @size in bytes, or -1.
	Size int64

	// Duration is @duration, or -1 when absent or malformed.
	Duration time.Duration

	// Bitrate is @bitrate, in bytes per second per Annex B.2.1.6, or 0.
	Bitrate int

	// SampleFrequency is @sampleFrequency in Hz, or 0.
	SampleFrequency int

	// Channels is @nrAudioChannels, or 0.
	Channels int

	// BitsPerSample is @bitsPerSample, or 0.
	BitsPerSample int
}

// Limits bounds one document. Zero fields take the defaults.
type Limits struct {
	// MaxObjects is the most objects passed to the callback; more is an
	// error matching xmlx.ErrLimit. Default 5000.
	MaxObjects int
}

// Decode reads a DIDL-Lite document from r and calls fn with each object in
// document order. An error from fn stops the decode and is returned. Decode
// tries strict XML first; if that fails on syntax before any object was
// delivered and the document is in memory, it retries leniently, which
// accepts HTML entities and stray ampersands that some servers emit.
func Decode(doc []byte, lim Limits, fn func(*Object) error) error {
	n := 0
	count := func(o *Object) error { n++; return fn(o) }
	err := decode(bytes.NewReader(doc), lim, false, count)
	var se *xml.SyntaxError
	if err != nil && n == 0 && errors.As(err, &se) {
		return decode(bytes.NewReader(doc), lim, true, fn)
	}
	return err
}

func decode(r io.Reader, lim Limits, lenient bool, fn func(*Object) error) error {
	if lim.MaxObjects <= 0 {
		lim.MaxObjects = 5000
	}
	x := xmlx.NewReader(r, xmlx.Limits{}, lenient)
	var (
		obj     *Object
		objects int
		sawRoot bool
	)
	for {
		tok, err := x.Token()
		if errors.Is(err, io.EOF) {
			if !sawRoot {
				return ErrNotDIDL
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("didl: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch depth := x.Depth(); {
			case depth == 1:
				if t.Name.Local != "DIDL-Lite" {
					return ErrNotDIDL
				}
				sawRoot = true
			case depth == 2 && (t.Name.Local == "item" || t.Name.Local == "container"):
				if objects++; objects > lim.MaxObjects {
					return fmt.Errorf("didl: %w: more than %d objects", xmlx.ErrLimit, lim.MaxObjects)
				}
				obj = newObject(t)
			case depth == 2:
				if err := x.Skip(); err != nil {
					return fmt.Errorf("didl: %w", err)
				}
			case depth == 3 && obj != nil:
				if err := obj.property(x, t); err != nil {
					return err
				}
			default:
				if err := x.Skip(); err != nil {
					return fmt.Errorf("didl: %w", err)
				}
			}
		case xml.EndElement:
			if x.Depth() == 1 && obj != nil {
				o := obj
				obj = nil
				if err := fn(o); err != nil {
					return err
				}
			}
		}
	}
}

func newObject(t xml.StartElement) *Object {
	o := &Object{Container: t.Name.Local == "container", ChildCount: -1}
	for _, a := range t.Attr {
		v := xmlx.TruncateString(a.Value, MaxProperty)
		switch a.Name.Local {
		case "id":
			o.ID = v
		case "parentID":
			o.ParentID = v
		case "refID":
			o.RefID = v
		case "restricted":
			o.Restricted = v == "1" || strings.EqualFold(v, "true")
		case "childCount":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				o.ChildCount = n
			}
		}
	}
	return o
}

// property reads one child element of an object.
func (o *Object) property(x *xmlx.Reader, t xml.StartElement) error {
	if t.Name.Local == "res" && (t.Name.Space == NSDIDL || t.Name.Space == "") {
		return o.res(x, t)
	}
	v, err := x.Text(MaxProperty)
	if err != nil {
		return fmt.Errorf("didl: %w", err)
	}
	v = strings.TrimSpace(v)
	switch t.Name.Space {
	case NSDC:
		switch t.Name.Local {
		case "title":
			setFirst(&o.Title, v)
		case "creator":
			setFirst(&o.Creator, v)
		case "date":
			setFirst(&o.Date, v)
		default:
			o.extra("dc:"+t.Name.Local, v)
		}
	case NSUPnP:
		switch t.Name.Local {
		case "class":
			setFirst(&o.Class, v)
		case "artist":
			switch role := attr(t, "role"); {
			case strings.EqualFold(role, "AlbumArtist"):
				setFirst(&o.AlbumArtist, v)
			case role == "" || strings.EqualFold(role, "Performer"):
				setFirst(&o.Artist, v)
			default:
				o.extra("upnp:artist@"+role, v)
			}
		case "album":
			setFirst(&o.Album, v)
		case "genre":
			setFirst(&o.Genre, v)
		case "originalTrackNumber":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && o.TrackNumber == 0 {
				o.TrackNumber = n
			}
		case "albumArtURI":
			setFirst(&o.AlbumArtURI, v)
		case "objectUpdateID":
			setFirst(&o.ObjectUpdateID, v)
		case "containerUpdateID":
			setFirst(&o.ContainerUpdateID, v)
		default:
			o.extra("upnp:"+t.Name.Local, v)
		}
	case NSDLNA:
		o.extra("dlna:"+t.Name.Local, v)
	}
	return nil
}

func setFirst(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (o *Object) extra(key, v string) {
	if v == "" {
		return
	}
	if o.Extra == nil {
		o.Extra = map[string][]string{}
	}
	vals, ok := o.Extra[key]
	if !ok && len(o.Extra) >= MaxExtra || len(vals) >= MaxExtraValues {
		return
	}
	o.Extra[key] = append(vals, v)
}

func (o *Object) res(x *xmlx.Reader, t xml.StartElement) error {
	r := Res{Size: -1, Duration: -1}
	for _, a := range t.Attr {
		v := strings.TrimSpace(a.Value)
		switch a.Name.Local {
		case "protocolInfo":
			r.ProtocolInfo = xmlx.TruncateString(v, MaxProperty)
		case "size":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
				r.Size = n
			}
		case "duration":
			if d, err := ParseDuration(v); err == nil {
				r.Duration = d
			}
		case "bitrate":
			r.Bitrate = atoiNonNeg(v)
		case "sampleFrequency":
			r.SampleFrequency = atoiNonNeg(v)
		case "nrAudioChannels":
			r.Channels = atoiNonNeg(v)
		case "bitsPerSample":
			r.BitsPerSample = atoiNonNeg(v)
		}
	}
	v, err := x.Text(MaxProperty)
	if err != nil {
		return fmt.Errorf("didl: %w", err)
	}
	r.URL = strings.TrimSpace(v)
	if len(o.Res) < MaxRes {
		o.Res = append(o.Res, r)
	}
	return nil
}

func atoiNonNeg(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// ParseDuration parses res@duration (Annex B.2.1.4): an optional sign, then
// H+:MM:SS with an optional fraction ".F+" or ".F0/F1". A negative duration
// is an error.
func ParseDuration(s string) (time.Duration, error) {
	bad := func() (time.Duration, error) { return 0, fmt.Errorf("didl: bad duration %q", s) }
	s = strings.TrimPrefix(s, "+")
	h, rest, ok := strings.Cut(s, ":")
	if !ok || h == "" || len(h) > 6 || !digits(h) {
		return bad()
	}
	if len(rest) < 5 || rest[2] != ':' || !digits(rest[:2]) || !digits(rest[3:5]) {
		return bad()
	}
	hours, _ := strconv.Atoi(h)
	mins, _ := strconv.Atoi(rest[:2])
	secs, _ := strconv.Atoi(rest[3:5])
	if mins > 59 || secs > 59 {
		return bad()
	}
	d := time.Duration(hours)*time.Hour + time.Duration(mins)*time.Minute + time.Duration(secs)*time.Second
	frac := rest[5:]
	if frac == "" {
		return d, nil
	}
	if frac[0] != '.' || len(frac) == 1 {
		return bad()
	}
	frac = frac[1:]
	if num, den, ok := strings.Cut(frac, "/"); ok {
		if num == "" || den == "" || len(num) > 9 || len(den) > 9 || !digits(num) || !digits(den) {
			return bad()
		}
		n, _ := strconv.Atoi(num)
		dd, _ := strconv.Atoi(den)
		if dd == 0 || n >= dd {
			return bad()
		}
		return d + time.Duration(int64(n)*int64(time.Second)/int64(dd)), nil
	}
	if !digits(frac) {
		return bad()
	}
	frac = (frac + "000000000")[:9] // nanoseconds; extra digits are dropped
	ns, _ := strconv.Atoi(frac)
	return d + time.Duration(ns), nil
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ProtocolInfo is a parsed res@protocolInfo:
// "protocol:network:contentFormat:additionalInfo" (ConnectionManager:3,
// Annex A).
type ProtocolInfo struct {
	Protocol       string
	Network        string
	ContentFormat  string
	AdditionalInfo string
}

// ParseProtocolInfo splits s into its four fields. A string with fewer than
// four fields is an error; the fourth field may contain colons.
func ParseProtocolInfo(s string) (ProtocolInfo, error) {
	parts := strings.SplitN(strings.TrimSpace(s), ":", 4)
	if len(parts) != 4 {
		return ProtocolInfo{}, fmt.Errorf("didl: bad protocolInfo %q", s)
	}
	return ProtocolInfo{Protocol: parts[0], Network: parts[1], ContentFormat: parts[2], AdditionalInfo: parts[3]}, nil
}

// Param returns the value of a "NAME=value" parameter of the fourth field,
// where parameters are separated by ";" (the DLNA convention, for example
// "DLNA.ORG_CI=1"). Names compare without regard to case.
func (p ProtocolInfo) Param(name string) (string, bool) {
	for kv := range strings.SplitSeq(p.AdditionalInfo, ";") {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// MIME returns the content format without parameters, in lower case, or ""
// for "*".
func (p ProtocolInfo) MIME() string {
	m, _, _ := strings.Cut(p.ContentFormat, ";")
	m = strings.ToLower(strings.TrimSpace(m))
	if m == "*" {
		return ""
	}
	return m
}
