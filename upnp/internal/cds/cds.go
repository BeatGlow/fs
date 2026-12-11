package cds

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/upnp/internal/didl"
	"github.com/BeatGlow/fs/upnp/internal/soap"
	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

// Filter is the property list sent with Browse unless the caller asks for
// "*". Properties of the DIDL-Lite namespace go without a prefix
// (ContentDirectory:4 §5.3.18); required properties come back anyway.
const Filter = "@id,@parentID,@childCount,@restricted,@refID,dc:title,dc:creator,dc:date," +
	"res,res@size,res@duration,res@protocolInfo,res@bitrate,res@sampleFrequency,res@nrAudioChannels,res@bitsPerSample," +
	"upnp:class,upnp:artist,upnp:album,upnp:genre,upnp:originalTrackNumber,upnp:albumArtURI," +
	"upnp:objectUpdateID,upnp:containerUpdateID"

// Error codes of Browse (ContentDirectory:4 table 32) and the Device
// Architecture (DA 1.1 table 3-3).
const (
	CodeInvalidAction      = 401
	CodeInvalidArgs        = 402
	CodeActionFailed       = 501
	CodeArgumentInvalid    = 600
	CodeArgumentOutOfRange = 601
	CodeOptionalAction     = 602
	CodeNoSuchObject       = 701
	CodeBadSortCriteria    = 709
	CodeCannotProcess      = 720
)

// ErrPaging reports a server whose Browse pages do not add up: a page that
// repeats the previous one.
var ErrPaging = errors.New("upnp: server returned the same Browse page twice")

// errTooManyObjects is the error of a Browse result with more objects than
// BrowseArgs.MaxObjects, as opposed to another limit of the DIDL-Lite reader.
var errTooManyObjects = fmt.Errorf("%w: too many objects", xmlx.ErrLimit)

// Client calls the ContentDirectory service of one device.
type Client struct {
	// HTTP sends the requests.
	HTTP *httpx.Client

	// Control is the control URL; ServiceType the type with its version.
	Control     *url.URL
	ServiceType string

	// MaxResponse bounds one SOAP response in bytes; MaxDIDL bounds the
	// Result document in bytes.
	MaxResponse int64
	MaxDIDL     int

	// Timeout bounds each call; zero means none.
	Timeout time.Duration
}

// Page is one Browse result.
type Page struct {
	Objects        []*didl.Object
	NumberReturned int
	TotalMatches   int
	UpdateID       uint32
	HasUpdateID    bool

	// Bytes is the length of the Result document received.
	Bytes int
}

// BrowseArgs are the in arguments of Browse.
type BrowseArgs struct {
	ObjectID       string
	Metadata       bool // BrowseMetadata instead of BrowseDirectChildren
	Filter         string
	StartingIndex  int
	RequestedCount int
	SortCriteria   string
	MaxObjects     int // objects accepted from the Result document
}

// Browse calls Browse once.
func (c *Client) Browse(ctx context.Context, a BrowseArgs) (*Page, error) {
	flag := "BrowseDirectChildren"
	if a.Metadata {
		flag = "BrowseMetadata"
	}
	out, err := c.call(ctx, "Browse", "Result", []soap.Arg{
		{Name: "ObjectID", Value: a.ObjectID},
		{Name: "BrowseFlag", Value: flag},
		{Name: "Filter", Value: a.Filter},
		{Name: "StartingIndex", Value: strconv.Itoa(a.StartingIndex)},
		{Name: "RequestedCount", Value: strconv.Itoa(a.RequestedCount)},
		{Name: "SortCriteria", Value: a.SortCriteria},
	})
	if err != nil {
		return nil, err
	}
	p := &Page{}
	p.NumberReturned, _ = strconv.Atoi(strings.TrimSpace(out["NumberReturned"]))
	p.TotalMatches, _ = strconv.Atoi(strings.TrimSpace(out["TotalMatches"]))
	if v, err := strconv.ParseUint(strings.TrimSpace(out["UpdateID"]), 10, 32); err == nil {
		p.UpdateID, p.HasUpdateID = uint32(v), true
	}
	result := out["Result"]
	p.Bytes = len(result)
	if strings.TrimSpace(result) == "" {
		return p, nil
	}
	// The reader's own count would fire without saying it was this one; the
	// callback sees the first object over the limit and says so.
	lim := didl.Limits{MaxObjects: a.MaxObjects}
	if a.MaxObjects > 0 {
		lim.MaxObjects = a.MaxObjects + 1
	}
	err = didl.Decode([]byte(result), lim, func(o *didl.Object) error {
		if a.MaxObjects > 0 && len(p.Objects) >= a.MaxObjects {
			return errTooManyObjects
		}
		p.Objects = append(p.Objects, o)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("upnp: Browse(%q) result: %w", a.ObjectID, err)
	}
	return p, nil
}

// Metadata returns the object with id itself (BrowseMetadata).
func (c *Client) Metadata(ctx context.Context, id, filter string) (*didl.Object, error) {
	p, err := c.Browse(ctx, BrowseArgs{ObjectID: id, Metadata: true, Filter: filter, MaxObjects: 1})
	if err != nil {
		return nil, err
	}
	if len(p.Objects) == 0 {
		return nil, &soap.Fault{Code: CodeNoSuchObject, Description: "BrowseMetadata returned no object"}
	}
	return p.Objects[0], nil
}

// ListArgs are the arguments of List.
type ListArgs struct {
	ObjectID     string
	Filter       string
	SortCriteria string
	PageSize     int
	MaxChildren  int

	// MaxBytes bounds the estimated memory of the listing, in bytes: for each
	// page the larger of the Result document and the [didl.Object.Size] of
	// its objects, summed. Zero means no bound.
	MaxBytes int64
}

// Listing is the full child list of a container.
type Listing struct {
	Objects     []*didl.Object
	UpdateID    uint32 // SystemUpdateID at the time of the first page
	HasUpdateID bool

	// Bytes is what List charged against MaxBytes.
	Bytes int64
}

// List returns all children of a container, paging with StartingIndex.
//
// TotalMatches 0 means "unknown" on some servers (ContentDirectory:4
// §5.5.8.2), so a short page does not end the listing; an empty page or
// reaching a known TotalMatches does. A server that ignores RequestedCount and
// sends everything at once is fine. A page whose first object repeats the
// previous page's first object ends with [ErrPaging]. More than MaxChildren
// objects, or Result documents longer than MaxBytes in all, end with an error
// matching [xmlx.ErrLimit].
func (c *Client) List(ctx context.Context, a ListArgs) (*Listing, error) {
	l := &Listing{}
	start := 0
	prevFirst := ""
	for first := true; ; first = false {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p, err := c.Browse(ctx, BrowseArgs{
			ObjectID:       a.ObjectID,
			Filter:         a.Filter,
			StartingIndex:  start,
			RequestedCount: a.PageSize,
			SortCriteria:   a.SortCriteria,
			MaxObjects:     a.MaxChildren - len(l.Objects) + 1,
		})
		if err != nil {
			if errors.Is(err, errTooManyObjects) {
				return nil, fmt.Errorf("upnp: container %q: %w: more than %d children", a.ObjectID, xmlx.ErrLimit, a.MaxChildren)
			}
			if errors.Is(err, xmlx.ErrLimit) {
				return nil, fmt.Errorf("upnp: container %q: %w", a.ObjectID, err)
			}
			return nil, err
		}
		if first {
			l.UpdateID, l.HasUpdateID = p.UpdateID, p.HasUpdateID
			if p.TotalMatches > a.MaxChildren {
				return nil, fmt.Errorf("upnp: container %q: %w: %d children, limit %d", a.ObjectID, xmlx.ErrLimit, p.TotalMatches, a.MaxChildren)
			}
		}
		// A document of bare elements keeps many times its length on the
		// heap, so charge the larger of the two.
		heap := 0
		for _, o := range p.Objects {
			heap += o.Size()
		}
		l.Bytes += int64(max(p.Bytes, heap))
		if a.MaxBytes > 0 && l.Bytes > a.MaxBytes {
			return nil, fmt.Errorf("upnp: container %q: %w: listing needs more than %d bytes of memory", a.ObjectID, xmlx.ErrLimit, a.MaxBytes)
		}
		if len(p.Objects) == 0 {
			return l, nil
		}
		if p.Objects[0].ID == prevFirst {
			return nil, fmt.Errorf("%w (container %q, index %d)", ErrPaging, a.ObjectID, start)
		}
		prevFirst = p.Objects[0].ID
		l.Objects = append(l.Objects, p.Objects...)
		if len(l.Objects) > a.MaxChildren {
			return nil, fmt.Errorf("upnp: container %q: %w: more than %d children", a.ObjectID, xmlx.ErrLimit, a.MaxChildren)
		}
		// Advance by the objects actually decoded: NumberReturned is a
		// claim, the document is the fact.
		start += len(p.Objects)
		if p.TotalMatches > 0 && start >= p.TotalMatches {
			return l, nil
		}
	}
}

// SystemUpdateID calls GetSystemUpdateID.
func (c *Client) SystemUpdateID(ctx context.Context) (uint32, error) {
	out, err := c.call(ctx, "GetSystemUpdateID", "", nil)
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseUint(strings.TrimSpace(out["Id"]), 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: GetSystemUpdateID returned %q", soap.ErrMalformed, out["Id"])
	}
	return uint32(v), nil
}

// SortCapabilities calls GetSortCapabilities and returns the property
// names, or nil for none.
func (c *Client) SortCapabilities(ctx context.Context) ([]string, error) {
	out, err := c.call(ctx, "GetSortCapabilities", "", nil)
	if err != nil {
		return nil, err
	}
	var caps []string
	for s := range strings.SplitSeq(out["SortCaps"], ",") {
		if s = strings.TrimSpace(s); s != "" {
			caps = append(caps, s)
		}
	}
	return caps, nil
}

func (c *Client) call(ctx context.Context, action, bigArg string, args []soap.Arg) (map[string]string, error) {
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	call := soap.Call{
		Client:      c.HTTP,
		URL:         c.Control,
		ServiceType: c.ServiceType,
		Action:      action,
		Args:        args,
		MaxBody:     c.MaxResponse,
		BigArg:      bigArg,
		MaxBigArg:   c.MaxDIDL,
	}
	return call.Do(ctx)
}
