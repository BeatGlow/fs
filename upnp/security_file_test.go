package upnp

import (
	"errors"
	"strconv"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

// sizedRes is a res element that lists size bytes for the media at path.
func sizedRes(path string, size int) string {
	return `<res protocolInfo="http-get:*:audio/mpeg:*" size="` + strconv.Itoa(size) + `">` + path + `</res>`
}

func TestReadFileLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		node     upnptest.Node
		maxRead  int64
		wantErr  error
		wantSize int
	}{
		{"unknown size over the limit", upnptest.Node{Title: "t", NoSize: true, Content: content(200, 1)}, 100, fs.ErrFileTooLarge, 0},
		{"unknown size within the limit", upnptest.Node{Title: "t", NoSize: true, Content: content(200, 1)}, 1000, nil, 200},
		{"listed size over the limit", upnptest.Node{Title: "t", Content: content(200, 1)}, 100, fs.ErrFileTooLarge, 0},
		{"longer than listed", upnptest.Node{Title: "t", ResPath: "/media/t.mp3", RawRes: sizedRes("/media/t.mp3", 10), Content: content(20, 1)}, 0, fs.ErrChanged, 0},
		{"much longer than listed", upnptest.Node{Title: "t", ResPath: "/media/t.mp3", RawRes: sizedRes("/media/t.mp3", 1024), Content: content(1<<20, 1)}, 0, fs.ErrChanged, 0},
		{"shorter than listed", upnptest.Node{Title: "t", ResPath: "/media/t.mp3", RawRes: sizedRes("/media/t.mp3", 30), Content: content(20, 1)}, 0, fs.ErrChanged, 0},
		{"as listed", upnptest.Node{Title: "t", ResPath: "/media/t.mp3", RawRes: sizedRes("/media/t.mp3", 20), Content: content(20, 1)}, 0, nil, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			node := tt.node
			_, f := dialMem(t, &upnptest.Node{Children: []*upnptest.Node{&node}}, WithMaxReadFile(tt.maxRead))
			b, err := f.ReadFile("t.mp3")
			if tt.wantErr == nil && err != nil || tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadFile error = %v, want %v", err, tt.wantErr)
			}
			if len(b) != tt.wantSize {
				t.Errorf("ReadFile returned %d bytes, want %d", len(b), tt.wantSize)
			}
		})
	}
}
