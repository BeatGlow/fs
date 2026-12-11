package upnp

import (
	"hash/fnv"
	gofs "io/fs"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/upnp/internal/didl"
)

// Item is the ContentDirectory metadata of a file or directory. It is the
// Sys value of the [io/fs.FileInfo] values an [FS] returns; [ItemOf] gets
// it. Tags in the media files themselves may differ: some servers rewrite or
// drop them.
type Item struct {
	// ObjectID is @id. IDs are opaque, and only stable as long as the
	// server keeps them; see [FS] about "~id=" paths.
	ObjectID string

	// ParentID is @parentID; RefID is @refID, the object a reference
	// item points at, or "".
	ParentID string
	RefID    string

	// Class is upnp:class, for example "object.item.audioItem.musicTrack".
	Class string

	// Title is dc:title as the server sent it. The entry name is derived
	// from it but cleaned and made unique.
	Title string

	// Creator, Artist, AlbumArtist, Album and Genre are dc:creator,
	// upnp:artist, upnp:artist with role "AlbumArtist", upnp:album and the
	// first upnp:genre.
	Creator     string
	Artist      string
	AlbumArtist string
	Album       string
	Genre       string

	// Date is dc:date as given, for example "2019-05-01".
	Date string

	// TrackNumber is upnp:originalTrackNumber, 0 when unknown.
	TrackNumber int

	// Duration is res@duration of the chosen resource, 0 when unknown.
	Duration time.Duration

	// Size is res@size of the chosen resource in bytes, or the length a
	// HEAD request reported; -1 when unknown.
	Size int64

	// Bitrate is res@bitrate, which the ContentDirectory spec defines in
	// bytes per second (Annex B.2.1.6), 0 when unknown.
	Bitrate int

	// SampleRate, Channels and BitsPerSample are res@sampleFrequency,
	// res@nrAudioChannels and res@bitsPerSample, 0 when unknown.
	SampleRate    int
	Channels      int
	BitsPerSample int

	// MIME is the content format of the chosen resource, lower case.
	MIME string

	// ProtocolInfo is res@protocolInfo of the chosen resource.
	ProtocolInfo string

	// URL is the chosen resource URL, resolved and allowed by the host
	// policy; "" when there is none.
	URL string

	// AlbumArtURI is upnp:albumArtURI resolved against the description URL,
	// or "" when absent or refused by the host policy. [FS.OpenAlbumArt]
	// opens the image itself, under the same policy.
	AlbumArtURI string

	// UpdateID is upnp:objectUpdateID for items and upnp:containerUpdateID
	// for containers, "" when the server has no Tracking Changes support.
	UpdateID string

	// ChildCount is @childCount of a container, -1 when unknown. It is a
	// hint: listings never rely on it.
	ChildCount int

	// Restricted is @restricted.
	Restricted bool

	// Extra holds other properties by qualified name, for example
	// "upnp:actor" or "dc:description", at most 64 keys.
	Extra map[string][]string
}

// ItemOf returns the [Item] of a FileInfo from this package.
func ItemOf(fi gofs.FileInfo) (*Item, bool) {
	it, ok := fi.Sys().(*Item)
	return it, ok && it != nil
}

// fileInfo implements [io/fs.FileInfo] and
// [github.com/BeatGlow/fs.IdentityInfo] for one object.
type fileInfo struct {
	name   string
	base   string // name parts before uniqueness, see assignNames
	ext    string
	obj    *didl.Object
	udn    string
	res    int      // index of the chosen resource, -1 for none
	resURL *url.URL // nil: none, or refused (resErr says why)
	resErr error
	size   int64 // -1 unknown
	mime   string
	art    string // resolved album art URL
	mod    time.Time
}

var _ fs.IdentityInfo = (*fileInfo)(nil)

func (fi *fileInfo) Name() string { return fi.name }

// Size returns the length in bytes, or 0 for containers and for items whose
// length is unknown.
func (fi *fileInfo) Size() int64 { return max(fi.size, 0) }

func (fi *fileInfo) ModTime() time.Time { return fi.mod }
func (fi *fileInfo) IsDir() bool        { return fi.obj.Container }

// Mode returns ModeDir|0555 for containers and 0444 for items.
func (fi *fileInfo) Mode() gofs.FileMode {
	if fi.obj.Container {
		return gofs.ModeDir | 0o555
	}
	return 0o444
}

// Sys returns a new [*Item].
func (fi *fileInfo) Sys() any {
	o := fi.obj
	it := &Item{
		ObjectID:    o.ID,
		ParentID:    o.ParentID,
		RefID:       o.RefID,
		Class:       o.Class,
		Title:       o.Title,
		Creator:     o.Creator,
		Artist:      o.Artist,
		AlbumArtist: o.AlbumArtist,
		Album:       o.Album,
		Genre:       o.Genre,
		Date:        o.Date,
		TrackNumber: o.TrackNumber,
		Size:        fi.size,
		MIME:        fi.mime,
		AlbumArtURI: fi.art,
		ChildCount:  o.ChildCount,
		Restricted:  o.Restricted,
		Extra:       cloneExtra(o.Extra),
		UpdateID:    o.ObjectUpdateID,
	}
	if o.Container {
		it.UpdateID = o.ContainerUpdateID
	}
	if fi.resURL != nil {
		it.URL = fi.resURL.String()
	}
	if fi.res >= 0 {
		r := o.Res[fi.res]
		it.Duration = max(r.Duration, 0)
		it.Bitrate = r.Bitrate
		it.SampleRate = r.SampleFrequency
		it.Channels = r.Channels
		it.BitsPerSample = r.BitsPerSample
		it.ProtocolInfo = r.ProtocolInfo
	}
	return it
}

// cloneExtra copies m and the slices in it, so a caller that writes to the
// result does not change the cached object other callers see.
func cloneExtra(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

// FileID returns "<UDN>/<object ID>": unique across servers, and stable as
// long as the server keeps its object IDs.
func (fi *fileInfo) FileID() string { return fi.udn + "/" + fi.obj.ID }

// Version returns a change token. Items: upnp:objectUpdateID when the server
// tracks changes, else a hash of res@size, dc:date, res@duration and the
// resource URL path, which catches replaced files but not edits that keep
// all four. Containers: upnp:containerUpdateID, or "".
func (fi *fileInfo) Version() string {
	o := fi.obj
	if o.Container {
		if o.ContainerUpdateID != "" {
			return "u:" + o.ContainerUpdateID
		}
		return ""
	}
	if o.ObjectUpdateID != "" {
		return "u:" + o.ObjectUpdateID
	}
	h := fnv.New64a()
	var dur time.Duration
	if fi.res >= 0 {
		dur = o.Res[fi.res].Duration
	}
	resPath := ""
	if fi.resURL != nil {
		resPath = fi.resURL.Path
	}
	for _, s := range []string{strconv.FormatInt(fi.size, 10), o.Date, strconv.FormatInt(int64(dur), 10), resPath} {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	return "h:" + strconv.FormatUint(h.Sum64(), 16)
}

func (fi *fileInfo) String() string { return fs.FormatFileInfo(fi) }

// withSize returns a copy of fi with size n.
func (fi *fileInfo) withSize(n int64) *fileInfo {
	c := *fi
	c.size = n
	return &c
}

// dirEntry adapts a fileInfo to [io/fs.DirEntry].
type dirEntry struct{ info *fileInfo }

func (e dirEntry) Name() string                 { return e.info.name }
func (e dirEntry) IsDir() bool                  { return e.info.IsDir() }
func (e dirEntry) Type() gofs.FileMode          { return e.info.Mode().Type() }
func (e dirEntry) Info() (gofs.FileInfo, error) { return e.info, nil }
func (e dirEntry) String() string               { return fs.FormatDirEntry(e) }

// parseDate reads dc:date: an ISO 8601 date, optionally with a time.
func parseDate(s string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02", "2006-01", "2006"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
