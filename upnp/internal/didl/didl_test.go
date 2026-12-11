package didl

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

const head = `<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/" xmlns:dlna="urn:schemas-dlna-org:metadata-1-0/" xmlns:v="urn:vendor">`

func decodeAll(t *testing.T, doc string, lim Limits) ([]*Object, error) {
	t.Helper()
	var out []*Object
	err := Decode([]byte(doc), lim, func(o *Object) error { out = append(out, o); return nil })
	return out, err
}

func TestDecode(t *testing.T) {
	t.Parallel()
	doc := head + `
<container id="1" parentID="0" childCount="12" restricted="1"><dc:title>Albums</dc:title><upnp:class>object.container</upnp:class><upnp:containerUpdateID>7</upnp:containerUpdateID></container>
<item id="2" parentID="1" refID="9" restricted="false">
 <dc:title> Song </dc:title><dc:title>ignored second</dc:title>
 <dc:creator>Creator</dc:creator><dc:date>2001-02-03</dc:date><dc:description>desc</dc:description>
 <upnp:class>object.item.audioItem.musicTrack</upnp:class>
 <upnp:artist role="AlbumArtist">Band</upnp:artist><upnp:artist>Singer</upnp:artist><upnp:artist role="Composer">Comp</upnp:artist>
 <upnp:album>LP</upnp:album><upnp:genre>Rock</upnp:genre><upnp:genre>Pop</upnp:genre>
 <upnp:originalTrackNumber>4</upnp:originalTrackNumber><upnp:albumArtURI>/art/2.jpg</upnp:albumArtURI>
 <upnp:objectUpdateID>3</upnp:objectUpdateID><upnp:actor>A</upnp:actor>
 <dlna:thing>d</dlna:thing><v:secret>dropped</v:secret>
 <res protocolInfo="http-get:*:audio/flac:DLNA.ORG_OP=01" size="1234" duration="1:02:03.5" bitrate="100000" sampleFrequency="44100" nrAudioChannels="2" bitsPerSample="16"> http://h/2.flac </res>
 <res protocolInfo="http-get:*:audio/mpeg:*" size="bad" duration="nope" bitrate="-1">http://h/2.mp3</res>
</item>
<desc id="x">vendor</desc>
</DIDL-Lite>`
	objs, err := decodeAll(t, doc, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 2 {
		t.Fatalf("%d objects", len(objs))
	}
	c, it := objs[0], objs[1]
	if !c.Container || c.ID != "1" || c.ChildCount != 12 || !c.Restricted || c.Title != "Albums" || c.ContainerUpdateID != "7" {
		t.Errorf("container = %+v", c)
	}
	if it.Container || it.RefID != "9" || it.Restricted || it.ChildCount != -1 || it.Title != "Song" || it.Creator != "Creator" || it.Date != "2001-02-03" ||
		it.Artist != "Singer" || it.AlbumArtist != "Band" || it.Album != "LP" || it.Genre != "Rock" || it.TrackNumber != 4 ||
		it.AlbumArtURI != "/art/2.jpg" || it.ObjectUpdateID != "3" {
		t.Errorf("item = %+v", it)
	}
	for k, want := range map[string]string{"dc:description": "desc", "upnp:actor": "A", "upnp:artist@Composer": "Comp", "dlna:thing": "d"} {
		if v := it.Extra[k]; len(v) != 1 || v[0] != want {
			t.Errorf("Extra[%s] = %q", k, v)
		}
	}
	if _, ok := it.Extra["v:secret"]; ok || len(it.Extra) != 4 {
		t.Errorf("Extra = %v", it.Extra)
	}
	if len(it.Res) != 2 {
		t.Fatalf("%d res", len(it.Res))
	}
	r := it.Res[0]
	if r.URL != "http://h/2.flac" || r.Size != 1234 || r.Duration != time.Hour+2*time.Minute+3500*time.Millisecond || r.Bitrate != 100000 || r.SampleFrequency != 44100 || r.Channels != 2 || r.BitsPerSample != 16 {
		t.Errorf("res = %+v", r)
	}
	if r2 := it.Res[1]; r2.Size != -1 || r2.Duration != -1 || r2.Bitrate != 0 {
		t.Errorf("bad attributes = %+v", r2)
	}
}

func TestDecodeErrors(t *testing.T) {
	t.Parallel()
	stop := errors.New("stop")
	for _, tc := range []struct {
		name string
		doc  string
		lim  Limits
		fn   func(*Object) error
		want error
	}{
		{"not didl", "<html/>", Limits{}, nil, ErrNotDIDL},
		{"empty", "", Limits{}, nil, ErrNotDIDL},
		{"too many", head + strings.Repeat(`<item id="x"/>`, 4) + "</DIDL-Lite>", Limits{MaxObjects: 3}, nil, xmlx.ErrLimit},
		{"callback error", head + `<item id="x"/></DIDL-Lite>`, Limits{}, func(*Object) error { return stop }, stop},
		{"truncated", head + `<item id="x"><dc:title>a`, Limits{}, nil, nil},
		{"truncated res", head + `<item id="x"><res>a`, Limits{}, nil, nil},
		{"deep", head + `<item>` + strings.Repeat("<a>", 40) + strings.Repeat("</a>", 40) + `</item></DIDL-Lite>`, Limits{}, nil, xmlx.ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fn := tc.fn
			if fn == nil {
				fn = func(*Object) error { return nil }
			}
			err := Decode([]byte(tc.doc), tc.lim, fn)
			if err == nil {
				t.Fatal("Decode succeeded")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLenientFallback(t *testing.T) {
	t.Parallel()
	objs, err := decodeAll(t, head+`<item id="1"><dc:title>Tom &amp; Jerry & Co&nbsp;Ltd</dc:title></item></DIDL-Lite>`, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if objs[0].Title != "Tom & Jerry & Co Ltd" {
		t.Errorf("title = %q", objs[0].Title)
	}
}

func TestAttributeBomb(t *testing.T) {
	t.Parallel()
	for name, bomb := range map[string]string{
		"strict":  strings.Repeat(`a="" `, 1<<20/5),
		"lenient": strings.Repeat("a ", 1<<20/2),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := decodeAll(t, head+`<item id="1" `+bomb+`/></DIDL-Lite>`, Limits{})
			if !errors.Is(err, xmlx.ErrLimit) {
				t.Errorf("err = %v, want xmlx.ErrLimit", err)
			}
		})
	}
}

func TestPropertyCaps(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString(head + `<item id="1"><dc:title>` + strings.Repeat("é", 3000) + `</dc:title>`)
	for i := range 100 {
		b.WriteString("<upnp:p" + strings.Repeat("x", i) + ">v</upnp:p" + strings.Repeat("x", i) + ">")
	}
	b.WriteString(strings.Repeat("<upnp:actor>a</upnp:actor>", 20))
	b.WriteString(strings.Repeat(`<res protocolInfo="http-get:*:*:*">u</res>`, 40))
	b.WriteString("</item></DIDL-Lite>")
	objs, err := decodeAll(t, b.String(), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	o := objs[0]
	if len(o.Title) > MaxProperty || !strings.HasPrefix(o.Title, "éé") {
		t.Errorf("title is %d bytes", len(o.Title))
	}
	if len(o.Extra) > MaxExtra || len(o.Res) != MaxRes {
		t.Errorf("Extra %d keys, %d res", len(o.Extra), len(o.Res))
	}
}

func TestParseDuration(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"0:00:00", 0, true},
		{"1:02:03", time.Hour + 2*time.Minute + 3*time.Second, true},
		{"+12:00:01.25", 12*time.Hour + time.Second + 250*time.Millisecond, true},
		{"0:00:01.1234567891", time.Second + 123456789, true},
		{"0:00:01.1/4", time.Second + 250*time.Millisecond, true},
		{"100:59:59", 100*time.Hour + 59*time.Minute + 59*time.Second, true},
		{"-0:00:01", 0, false},
		{"0:60:00", 0, false},
		{"0:00:60", 0, false},
		{"0:0:00", 0, false},
		{"00:00", 0, false},
		{":00:00", 0, false},
		{"0:00:00.", 0, false},
		{"0:00:00x", 0, false},
		{"0:00:00.4/4", 0, false},
		{"0:00:00.1/0", 0, false},
		{"0:00:00./2", 0, false},
		{"0:00:00.a", 0, false},
		{"1234567:00:00", 0, false},
	} {
		got, err := ParseDuration(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v, ok %v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestProtocolInfo(t *testing.T) {
	t.Parallel()
	p, err := ParseProtocolInfo(" http-get:*:audio/mpeg; codec=x:DLNA.ORG_PN=MP3;DLNA.ORG_CI=1;x=a:b ")
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocol != "http-get" || p.Network != "*" || p.MIME() != "audio/mpeg" {
		t.Errorf("parsed %+v", p)
	}
	if v, ok := p.Param("dlna.org_ci"); !ok || v != "1" {
		t.Errorf("CI = %q, %v", v, ok)
	}
	if v, ok := p.Param("x"); !ok || v != "a:b" {
		t.Errorf("x = %q", v)
	}
	if _, ok := p.Param("nope"); ok {
		t.Error("found a missing param")
	}
	if p, _ := ParseProtocolInfo("http-get:*:*:*"); p.MIME() != "" {
		t.Error("* MIME")
	}
	if _, err := ParseProtocolInfo("http-get:*:audio/mpeg"); err == nil {
		t.Error("three fields accepted")
	}
}

func FuzzDIDL(f *testing.F) {
	f.Add([]byte(head + `<item id="1"><dc:title>t</dc:title><res protocolInfo="http-get:*:audio/mpeg:*" size="1" duration="0:00:01">u</res></item></DIDL-Lite>`))
	f.Add([]byte(head + `<container id="0"><dc:title>a&nbsp;&</dc:title></container></DIDL-Lite>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		n := 0
		_ = Decode(b, Limits{MaxObjects: 50}, func(o *Object) error {
			n++
			if len(o.Title) > MaxProperty || len(o.Res) > MaxRes || len(o.Extra) > MaxExtra {
				t.Errorf("limits not applied: %d title bytes, %d res, %d extra", len(o.Title), len(o.Res), len(o.Extra))
			}
			return nil
		})
		if n > 100 { // strict and lenient passes together
			t.Errorf("%d objects", n)
		}
	})
}

func FuzzDuration(f *testing.F) {
	for _, s := range []string{"1:02:03", "0:00:00.5", "0:00:00.1/3", "+1:00:00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDuration(s)
		if err == nil && d < 0 {
			t.Errorf("ParseDuration(%q) = %v", s, d)
		}
	})
}

func FuzzProtocolInfo(f *testing.F) {
	f.Add("http-get:*:audio/mpeg:DLNA.ORG_CI=1")
	f.Fuzz(func(_ *testing.T, s string) {
		p, err := ParseProtocolInfo(s)
		if err != nil {
			return
		}
		_ = p.MIME()
		_, _ = p.Param("DLNA.ORG_CI")
	})
}
