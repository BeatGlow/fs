package cds

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/upnp/internal/didl"
	"github.com/BeatGlow/fs/upnp/internal/soap"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

func tree(n int) *upnptest.Node {
	root := &upnptest.Node{}
	for i := range n {
		root.Children = append(root.Children, &upnptest.Node{ID: fmt.Sprintf("i%03d", i), Title: fmt.Sprint(i), Content: []byte("x")})
	}
	return root
}

func client(t *testing.T, s *upnptest.Server) *Client {
	t.Helper()
	h, err := httpx.New(httpx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(s.URL + s.ControlPath)
	return &Client{HTTP: h, Control: u, ServiceType: s.ServiceType, MaxResponse: 1 << 20, MaxDIDL: 1 << 20, Timeout: 5 * time.Second}
}

func TestList(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		quirk       func(*upnptest.Server)
		page, max   int
		want        int
		wantErr     error
		wantBrowses int64
	}{
		{"pages", nil, 4, 100, 10, nil, 3},
		{"exact pages", nil, 5, 100, 10, nil, 2},
		{"all at once", nil, 0, 100, 10, nil, 1},
		{"ignores count", func(s *upnptest.Server) { s.IgnoreCount = true }, 3, 100, 10, nil, 1},
		{"total unknown", func(s *upnptest.Server) { s.ZeroTotal = true }, 4, 100, 10, nil, 4},
		{"repeats", func(s *upnptest.Server) { s.RepeatPages = true }, 4, 100, 0, ErrPaging, 2},
		{"total over max", nil, 4, 5, 0, xmlx.ErrLimit, 1},
		{"objects over max", func(s *upnptest.Server) { s.ZeroTotal = true }, 4, 5, 0, xmlx.ErrLimit, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := upnptest.New(tree(10))
			defer s.Close()
			if tc.quirk != nil {
				tc.quirk(s)
			}
			l, err := client(t, s).List(t.Context(), ListArgs{ObjectID: "0", Filter: "*", PageSize: tc.page, MaxChildren: tc.max})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if len(l.Objects) != tc.want || !l.HasUpdateID {
					t.Errorf("%d objects, update ID %v", len(l.Objects), l.HasUpdateID)
				}
			}
			if got := s.Browses(); got != tc.wantBrowses {
				t.Errorf("%d Browse calls, want %d", got, tc.wantBrowses)
			}
		})
	}
}

func TestListLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		max      int
		maxBytes int64
		maxDIDL  int
		wantMsg  string // wanted in the error text
		wantErr  bool
	}{
		{"within both", 100, 1 << 20, 1 << 20, "", false},
		{"bytes over", 100, 1000, 1 << 20, "more than 1000 bytes of memory", true},
		{"children over", 5, 1 << 20, 1 << 20, "more than 5 children", true},
		{"document over on a later page", 100, 1 << 20, 1200, "longer than 1200 bytes", true}, // another limit, not a child count
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := tree(10)
			root.Children[9].Title = strings.Repeat("x", 3000) // only the last page is long
			s := upnptest.New(root)
			defer s.Close()
			s.ZeroTotal = true
			s.PageCap = 2
			c := client(t, s)
			c.MaxDIDL = tc.maxDIDL
			l, err := c.List(t.Context(), ListArgs{ObjectID: "0", Filter: "*", PageSize: 2, MaxChildren: tc.max, MaxBytes: tc.maxBytes})
			if !tc.wantErr {
				if err != nil || len(l.Objects) != 10 || l.Bytes <= 0 {
					t.Fatalf("List = %v objects, %d bytes, %v", l, l.Bytes, err)
				}
				return
			}
			if !errors.Is(err, xmlx.ErrLimit) {
				t.Fatalf("err = %v, want xmlx.ErrLimit", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("err = %q, want it to contain %q", err, tc.wantMsg)
			}
			if tc.wantMsg != "more than 5 children" && strings.Contains(err.Error(), "children") {
				t.Errorf("err = %q blames the child count", err)
			}
		})
	}
}

func TestActions(t *testing.T) {
	t.Parallel()
	s := upnptest.New(tree(2))
	defer s.Close()
	s.SortCaps = "dc:title, upnp:class,"
	c := client(t, s)
	o, err := c.Metadata(t.Context(), "i001", Filter)
	if err != nil || o.ID != "i001" || o.Title != "1" {
		t.Errorf("Metadata = %+v, %v", o, err)
	}
	var f *soap.Fault
	if _, err := c.Metadata(t.Context(), "nope", Filter); !errors.As(err, &f) || f.Code != CodeNoSuchObject {
		t.Errorf("Metadata(nope) = %v", err)
	}
	s.RawResult = " "
	if _, err := c.Metadata(t.Context(), "i001", Filter); !errors.As(err, &f) || f.Code != CodeNoSuchObject {
		t.Errorf("Metadata with an empty result = %v", err)
	}
	s.RawResult = "<bad"
	if _, err := c.Browse(t.Context(), BrowseArgs{ObjectID: "0"}); err == nil {
		t.Error("Browse with a broken result succeeded")
	}
	s.RawResult = ""
	id, err := c.SystemUpdateID(t.Context())
	if err != nil || id != 1 {
		t.Errorf("SystemUpdateID = %d, %v", id, err)
	}
	caps, err := c.SortCapabilities(t.Context())
	if err != nil || len(caps) != 2 || caps[1] != "upnp:class" {
		t.Errorf("SortCapabilities = %q, %v", caps, err)
	}
	if args := s.LastArgs(); len(args) != 0 {
		t.Errorf("GetSortCapabilities sent %v", args)
	}
	s.ServiceType = "urn:schemas-upnp-org:service:ContentDirectory:2" // the client now sends a type the server rejects
	if _, err := c.SystemUpdateID(t.Context()); !errors.As(err, &f) || f.Code != CodeInvalidAction {
		t.Errorf("wrong service type = %v", err)
	}
	if _, err := c.SortCapabilities(t.Context()); err == nil {
		t.Error("SortCapabilities succeeded")
	}
}

func TestSystemUpdateIDMalformed(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"a.mp3": {Data: []byte("a")}}
	root, err := upnptest.FromFS(fsys)
	if err != nil {
		t.Fatal(err)
	}
	s := upnptest.New(root)
	defer s.Close()
	s.EmptyEnvelope = true
	if _, err := client(t, s).List(t.Context(), ListArgs{ObjectID: "0", PageSize: 1, MaxChildren: 5}); !errors.Is(err, soap.ErrMalformed) {
		t.Errorf("List with an empty envelope = %v", err)
	}
}

func TestPickRes(t *testing.T) {
	t.Parallel()
	res := func(pi string, size int64, bitrate int) didl.Res {
		return didl.Res{URL: "http://h/x", ProtocolInfo: pi, Size: size, Bitrate: bitrate}
	}
	audio := "object.item.audioItem.musicTrack"
	for _, tc := range []struct {
		name  string
		class string
		res   []didl.Res
		want  int
	}{
		{"none", audio, nil, -1},
		{"only rtsp", audio, []didl.Res{res("rtsp-rtp-udp:*:audio/mpeg:*", 10, 0)}, -1},
		{"playlist skipped", audio, []didl.Res{res("http-get:*:audio/x-mpegurl:*", 10, 0), res("http-get:*:audio/mpeg:*", 5, 0)}, 1},
		{"vendor playlist", audio, []didl.Res{res("http-get:*:application/x-foo-playlist:*", 10, 0)}, -1},
		{"no url", audio, []didl.Res{{ProtocolInfo: "http-get:*:audio/mpeg:*"}}, -1},
		{"bad protocolInfo", audio, []didl.Res{res("garbage", 10, 0)}, -1},
		{"class match beats size", audio, []didl.Res{res("http-get:*:image/jpeg:*", 999, 0), res("http-get:*:audio/flac:*", 10, 0)}, 1},
		{"original beats transcode", audio, []didl.Res{res("http-get:*:audio/mpeg:DLNA.ORG_CI=1", 999, 0), res("http-get:*:audio/flac:DLNA.ORG_CI=0", 10, 0)}, 1},
		{"largest", audio, []didl.Res{res("http-get:*:audio/mpeg:*", 10, 0), res("http-get:*:audio/flac:*", 20, 0)}, 1},
		{"bitrate when no size", audio, []didl.Res{res("http-get:*:audio/mpeg:*", -1, 100), res("http-get:*:audio/mpeg:*", -1, 200)}, 1},
		{"document order", audio, []didl.Res{res("http-get:*:audio/mpeg:*", 10, 0), res("http-get:*:audio/mpeg:*", 10, 0)}, 0},
		{"video", "object.item.videoItem", []didl.Res{res("http-get:*:audio/mpeg:*", 99, 0), res("http-get:*:video/mp4:*", 1, 0)}, 1},
		{"image", "object.item.imageItem.photo", []didl.Res{res("http-get:*:video/mp4:*", 99, 0), res("http-get:*:image/png:*", 1, 0)}, 1},
		{"unknown class", "object.item", []didl.Res{res("http-get:*:audio/mpeg:*", 1, 0), res("http-get:*:video/mp4:*", 2, 0)}, 1},
	} {
		o := &didl.Object{Class: tc.class, Res: tc.res}
		if got := PickRes(o); got != tc.want {
			t.Errorf("%s: PickRes = %d, want %d", tc.name, got, tc.want)
		}
	}
}
