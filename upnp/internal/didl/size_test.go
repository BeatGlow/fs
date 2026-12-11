package didl

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// heapInUse returns the live heap after a collection.
func heapInUse() int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc) //nolint:gosec // a heap size fits an int64
}

// TestSizeTracksHeap decodes documents built to cost much more memory than
// text, and checks that the retained heap is not much above what Size
// charged, and that Size is not far above it either.
func TestSizeTracksHeap(t *testing.T) {
	// Not parallel: it measures the process heap.
	const n = 5000
	for _, tc := range []struct {
		name string
		item func(i int) string
	}{
		{"bare items", func(i int) string { return fmt.Sprintf(`<item id="%d"/>`, i) }},
		{"empty resources", func(i int) string {
			return fmt.Sprintf(`<item id="%d">`, i) + strings.Repeat("<res/>", 32) + `</item>`
		}},
		{"tiny extra properties", func(i int) string {
			var b strings.Builder
			fmt.Fprintf(&b, `<item id="%d">`, i)
			for k := range 64 {
				fmt.Fprintf(&b, "<dc:k%d>v</dc:k%d>", k, k)
			}
			return b.String() + `</item>`
		}},
		{"typical track", func(i int) string {
			return fmt.Sprintf(`<item id="%d" parentID="0" restricted="1"><dc:title>Track %d of the album</dc:title><upnp:class>object.item.audioItem.musicTrack</upnp:class><upnp:artist>Some Artist</upnp:artist><res protocolInfo="http-get:*:audio/mpeg:*" size="4000000">http://192.168.1.10:8200/MediaItems/%d.mp3</res></item>`, i, i, i)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">`)
			for i := range n {
				b.WriteString(tc.item(i))
			}
			b.WriteString("</DIDL-Lite>")
			doc := []byte(b.String())

			before := heapInUse()
			var objs []*Object
			charged := 0
			err := Decode(doc, Limits{MaxObjects: n}, func(o *Object) error {
				objs = append(objs, o)
				charged += o.Size()
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			after := heapInUse()
			runtime.KeepAlive(objs)
			runtime.KeepAlive(doc) // the document was live while the objects were decoded
			kept := after - before
			t.Logf("%d objects: %d bytes of text, %d charged, %d kept", len(objs), len(doc), charged, kept)
			if kept > 3*int64(charged) {
				t.Errorf("kept %d bytes, more than 3 times the %d charged", kept, charged)
			}
			if int64(charged) > 3*kept {
				t.Errorf("charged %d bytes, more than 3 times the %d kept", charged, kept)
			}
		})
	}
}
