package upnp

import (
	"bytes"
	"errors"
	"io"
	gofs "io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/upnp/internal/didl"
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

func TestReadStopsAtListedSize(t *testing.T) {
	t.Parallel()
	body := content(5000, 9)
	root := &upnptest.Node{Children: []*upnptest.Node{
		{Title: "t", ResPath: "/media/t.mp3", RawRes: sizedRes("/media/t.mp3", 1000), Content: body},
	}}
	_, f := dialMem(t, root)
	fl, err := f.Open("t.mp3")
	if err != nil {
		t.Fatal(err)
	}
	file := fl.(*File)
	defer func() { _ = file.Close() }()

	// One large read must not run past the listed size.
	buf := make([]byte, 4096)
	n, err := file.Read(buf)
	if n > 1000 {
		t.Fatalf("Read returned %d bytes, the listing says 1000", n)
	}
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	rest, err := io.ReadAll(file)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if got := slices.Concat(buf[:n], rest); !bytes.Equal(got, body[:1000]) {
		t.Errorf("read %d bytes, want the first 1000 of the body", len(got))
	}
}

func TestContentRangeTotalMustMatchListing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		listed  int
		wantErr error
	}{
		{"total differs", 1000, fs.ErrChanged},
		{"total matches", 5000, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := &upnptest.Node{Children: []*upnptest.Node{
				{Title: "t", ResPath: "/media/t.mp3", RawRes: sizedRes("/media/t.mp3", tt.listed), Content: content(5000, 9)},
			}}
			_, f := dialMem(t, root)
			fl, err := f.Open("t.mp3")
			if err != nil {
				t.Fatal(err)
			}
			file := fl.(*File)
			defer func() { _ = file.Close() }()
			if _, err := file.Seek(10, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			_, err = file.Read(make([]byte, 100))
			if tt.wantErr == nil && err != nil || tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("Read after Seek = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestItemExtraIsACopy(t *testing.T) {
	t.Parallel()
	fi := &fileInfo{
		obj: &didl.Object{ID: "1", Extra: map[string][]string{"upnp:actor": {"A", "B"}}},
		res: -1,
	}
	first := fi.Sys().(*Item)
	first.Extra["upnp:actor"][0] = "changed"
	first.Extra["upnp:actor"] = append(first.Extra["upnp:actor"], "C")
	first.Extra["new"] = []string{"x"}

	second := fi.Sys().(*Item)
	if got := second.Extra["upnp:actor"]; !slices.Equal(got, []string{"A", "B"}) || len(second.Extra) != 1 {
		t.Errorf("Extra after a caller wrote to its copy = %v", second.Extra)
	}
}

// closeWithin runs fn in a goroutine and fails the test unless it returns
// within d.
func closeWithin(t *testing.T, d time.Duration, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Close = %v", err)
		}
	case <-time.After(d):
		t.Fatalf("Close still blocked after %v", d)
	}
}

func TestCloseDoesNotWaitForReadDir(t *testing.T) {
	t.Parallel()
	s, f := dialMem(t, library())
	dir, err := f.Open("Photos")
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()
	s.Delay = time.Minute
	s.Unlock()

	errc := make(chan error, 1)
	go func() {
		_, err := dir.(*File).ReadDirContext(nil, -1) //nolint:staticcheck // nil means no cancellation
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond) // let the call reach the server

	closeWithin(t, 2*time.Second, dir.Close)
	select {
	case err := <-errc:
		if !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("ReadDir interrupted by Close = %v, want ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadDir still running after Close")
	}
}

func TestCloseDoesNotWaitForStalledRead(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	media := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(media.Close)
	t.Cleanup(func() { close(release) })

	// The media server shares the loopback host of the device, which the
	// host policy allows.
	root := &upnptest.Node{Children: []*upnptest.Node{
		{Title: "t", RawRes: sizedRes(media.URL+"/t.mp3", 1000), Content: []byte("x")},
	}}
	s := newServer(t, root)
	f := dialT(t, s)
	file, err := f.Open("t.mp3")
	if err != nil {
		t.Fatal(err)
	}

	errc := make(chan error, 1)
	go func() {
		_, err := file.Read(make([]byte, 100))
		errc <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the media server got no request")
	}
	time.Sleep(50 * time.Millisecond) // let Read block on the body

	closeWithin(t, 2*time.Second, file.Close)
	select {
	case err := <-errc:
		if !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("Read interrupted by Close = %v, want ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read still running after Close")
	}
}
