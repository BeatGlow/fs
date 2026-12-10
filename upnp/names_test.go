package upnp

import (
	"net/url"
	"testing"

	"github.com/BeatGlow/fs/upnp/internal/didl"
)

func TestNamePartsExtension(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		class    string
		resURL   string
		mime     string
		wantBase string
		wantExt  string
	}{
		{"flac url", "object.item.audioItem.musicTrack", "http://h/a/stream.flac?x=1", "audio/flac", "T", ".flac"},
		{"audio labelled quicktime", "object.item.audioItem.musicTrack", "http://h/a/stream.mov?Static=true", "video/quicktime", "T", ".m4a"},
		{"audio labelled video/mp4", "object.item.audioItem.musicTrack", "http://h/a/1", "video/mp4", "T", ".m4a"},
		{"video stays mov", "object.item.videoItem.movie", "http://h/a/stream.mov", "video/quicktime", "T", ".mov"},
		{"audio mp3 unchanged", "object.item.audioItem", "http://h/a/1", "audio/mpeg", "T", ".mp3"},
		{"unknown mime", "object.item.audioItem", "http://h/a/1", "audio/x-unknown", "T", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.resURL)
			if err != nil {
				t.Fatal(err)
			}
			o := &didl.Object{ID: "1", Title: "T", Class: tt.class}
			base, ext := nameParts(o, u, tt.mime)
			if base != tt.wantBase || ext != tt.wantExt {
				t.Errorf("nameParts = %q, %q, want %q, %q", base, ext, tt.wantBase, tt.wantExt)
			}
		})
	}
}
