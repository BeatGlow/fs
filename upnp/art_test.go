package upnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

// artTree is a container and an item with art of the kinds the tests open.
func artTree(art []byte) *upnptest.Node {
	return &upnptest.Node{Children: []*upnptest.Node{
		{Title: "Album", Container: true, AlbumArtURI: "/art/album.jpg", ArtContent: art, ArtMIME: "image/jpeg", Children: []*upnptest.Node{
			{Title: "Track", Content: content(10, 1), AlbumArtURI: "/art/track.png?size=large", ArtContent: art, ArtMIME: "image/png; charset=binary"},
			{Title: "Bare", Content: content(10, 2)},
			{Title: "Gone", Content: content(10, 3), AlbumArtURI: "/art/gone.jpg"},
		}},
	}}
}

func TestOpenAlbumArt(t *testing.T) {
	t.Parallel()
	art := content(3000, 7)
	_, f := dialMem(t, artTree(art))

	tests := []struct {
		name     string
		path     string
		wantMIME string
	}{
		{"item", "Album/Track.mp3", "image/png"},
		{"container", "Album", "image/jpeg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file, err := f.OpenAlbumArt(t.Context(), tt.path)
			if err != nil {
				t.Fatalf("OpenAlbumArt(%q) = %v", tt.path, err)
			}
			defer func() { _ = file.Close() }()
			fi, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if fi.Size() != int64(len(art)) || fi.IsDir() || fi.Mode() != 0o444 {
				t.Errorf("Stat = size %d, dir %v, mode %v, want size %d, a regular file, 0444", fi.Size(), fi.IsDir(), fi.Mode(), len(art))
			}
			it, ok := ItemOf(fi)
			if !ok {
				t.Fatalf("Sys() = %T, want *Item", fi.Sys())
			}
			if it.MIME != tt.wantMIME || it.Size != int64(len(art)) || it.Duration != 0 || it.ProtocolInfo != "" {
				t.Errorf("Item = MIME %q, size %d, duration %v, protocolInfo %q; want MIME %q, size %d, and no media fields", it.MIME, it.Size, it.Duration, it.ProtocolInfo, tt.wantMIME, len(art))
			}
			got, err := io.ReadAll(file)
			if err != nil || !bytes.Equal(got, art) {
				t.Fatalf("ReadAll = %d bytes, %v; want the art", len(got), err)
			}
			// Seek and ReadAt work on the in-memory image.
			buf := make([]byte, 10)
			if n, err := file.(io.ReaderAt).ReadAt(buf, 100); err != nil || n != 10 || !bytes.Equal(buf, art[100:110]) {
				t.Errorf("ReadAt(100) = %d, %v", n, err)
			}
			if pos, err := file.(io.Seeker).Seek(-4, io.SeekEnd); err != nil || pos != int64(len(art)-4) {
				t.Errorf("Seek(-4, End) = %d, %v", pos, err)
			}
			if err := file.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			if err := file.Close(); !errors.Is(err, gofs.ErrClosed) {
				t.Errorf("second Close = %v, want ErrClosed", err)
			}
			if _, err := file.Read(buf); !errors.Is(err, gofs.ErrClosed) {
				t.Errorf("Read after Close = %v, want ErrClosed", err)
			}
		})
	}
}

func TestOpenAlbumArt_Errors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		want error
	}{
		{"no art", "Album/Bare.mp3", gofs.ErrNotExist},
		{"server answers 404", "Album/Gone.mp3", gofs.ErrNotExist},
		{"no such object", "Album/Nothing.mp3", gofs.ErrNotExist},
		{"invalid path", "/Album", gofs.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, f := dialMem(t, artTree(content(100, 1)))
			file, err := f.OpenAlbumArt(t.Context(), tt.path)
			var pe *gofs.PathError
			if !errors.Is(err, tt.want) || !errors.As(err, &pe) || file != nil {
				t.Errorf("OpenAlbumArt(%q) = %v, %v; want a *PathError matching %v and no file", tt.path, file, err, tt.want)
			}
		})
	}
}

func TestOpenAlbumArt_NilContextAndClosed(t *testing.T) {
	t.Parallel()
	art := content(50, 1)
	_, f := dialMem(t, artTree(art))
	file, err := f.OpenAlbumArt(nil, "Album") //nolint:staticcheck // nil means no cancellation
	if err != nil {
		t.Fatalf("OpenAlbumArt(nil ctx) = %v", err)
	}
	_ = file.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.OpenAlbumArt(ctx, "Album"); !errors.Is(err, context.Canceled) {
		t.Errorf("OpenAlbumArt(cancelled ctx) = %v, want Canceled", err)
	}
	_ = f.Close()
	if _, err := f.OpenAlbumArt(t.Context(), "Album"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("OpenAlbumArt after Close = %v, want ErrClosed", err)
	}
}

// TestOpenAlbumArt_HostPolicy: art on another host or with another scheme is
// refused before any request, WithCrossHost lifts the host rule, and only
// http and https pass either way.
func TestOpenAlbumArt_HostPolicy(t *testing.T) {
	t.Parallel()
	art := content(64, 3)
	tests := []struct {
		name      string
		uri       string
		opts      []fs.OpenOption
		wantErr   error // matched when set
		wantGets  int64
		wantNoErr bool
	}{
		{name: "same host any port", uri: "http://mem.test:1/art/a.jpg", wantNoErr: true, wantGets: 1},
		{name: "other host refused", uri: "http://other.test/art/a.jpg", wantErr: ErrHostPolicy},
		{name: "other host allowed", uri: "http://other.test/art/a.jpg", opts: []fs.OpenOption{WithCrossHost()}, wantNoErr: true, wantGets: 1},
		{name: "ftp refused", uri: "ftp://mem.test/art/a.jpg", wantErr: ErrHostPolicy},
		{name: "ftp refused even with cross host", uri: "ftp://other.test/art/a.jpg", opts: []fs.OpenOption{WithCrossHost()}, wantErr: ErrHostPolicy},
		{name: "file refused even with cross host", uri: "file:///etc/passwd", opts: []fs.OpenOption{WithCrossHost()}, wantErr: ErrHostPolicy},
		{name: "userinfo refused", uri: "http://user@mem.test/art/a.jpg", wantErr: ErrHostPolicy},
		// https passes the policy; the in-memory server speaks no TLS, so the
		// request itself fails.
		{name: "https passes the policy", uri: "https://mem.test/art/a.jpg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := &upnptest.Node{Children: []*upnptest.Node{
				{Title: "Track", Content: content(10, 1), AlbumArtURI: tt.uri, ArtContent: art, ArtMIME: "image/jpeg"},
			}}
			s, f := dialMem(t, root, tt.opts...)
			file, err := f.OpenAlbumArt(t.Context(), "Track.mp3")
			if file != nil {
				_ = file.Close()
			}
			switch {
			case tt.wantNoErr && err != nil:
				t.Fatalf("OpenAlbumArt = %v, want success", err)
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr):
				t.Fatalf("OpenAlbumArt = %v, want %v", err, tt.wantErr)
			case !tt.wantNoErr && tt.wantErr == nil && (err == nil || errors.Is(err, ErrHostPolicy)):
				t.Fatalf("OpenAlbumArt = %v, want a transport error that is not a host policy refusal", err)
			}
			if got := s.ArtGets(); got != tt.wantGets {
				t.Errorf("server saw %d art requests, want %d", got, tt.wantGets)
			}
			// The listing hides a refused URL, as before.
			fi, err := f.Stat("Track.mp3")
			if err != nil {
				t.Fatal(err)
			}
			it, _ := ItemOf(fi)
			if tt.wantErr != nil && it.AlbumArtURI != "" {
				t.Errorf("Item.AlbumArtURI = %q for a refused URL, want empty", it.AlbumArtURI)
			}
		})
	}
}

func TestOpenAlbumArt_TooLarge(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		size     int
		noLength bool
		wantErr  error
	}{
		{name: "at the limit", size: maxAlbumArt},
		{name: "over, length announced", size: maxAlbumArt + 1, wantErr: fs.ErrFileTooLarge},
		{name: "over, no length", size: maxAlbumArt + 1, noLength: true, wantErr: fs.ErrFileTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := &upnptest.Node{Children: []*upnptest.Node{
				{Title: "Track", Content: content(10, 1), AlbumArtURI: "/art/big.jpg", ArtContent: make([]byte, tt.size)},
			}}
			s, f := dialMem(t, root)
			s.Lock()
			s.ArtNoLength = tt.noLength
			s.Unlock()
			file, err := f.OpenAlbumArt(t.Context(), "Track.mp3")
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("OpenAlbumArt = %v, want success", err)
				}
				defer func() { _ = file.Close() }()
				if fi, _ := file.Stat(); fi.Size() != int64(tt.size) {
					t.Errorf("size = %d, want %d", fi.Size(), tt.size)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) || file != nil {
				t.Errorf("OpenAlbumArt = %v, %v; want ErrFileTooLarge and no file", file, err)
			}
		})
	}
}

// TestOpenAlbumArt_CancelDuringRead cancels the context while the server
// holds the second half of the image back.
func TestOpenAlbumArt_CancelDuringRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		root := &upnptest.Node{Children: []*upnptest.Node{
			{Title: "Track", Content: content(10, 1), AlbumArtURI: "/art/slow.jpg", ArtContent: content(4096, 1)},
		}}
		s, f := dialMem(t, root)
		s.Lock()
		s.ArtStall = time.Hour
		s.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() {
			_, err := f.OpenAlbumArt(ctx, "Track.mp3")
			errc <- err
		}()
		synctest.Wait() // the call is blocked in the body read
		select {
		case err := <-errc:
			t.Fatalf("OpenAlbumArt returned early: %v", err)
		default:
		}
		cancel()
		err := <-errc
		var pe *gofs.PathError
		if !errors.Is(err, context.Canceled) || !errors.As(err, &pe) {
			t.Errorf("OpenAlbumArt = %v, want a *PathError wrapping Canceled", err)
		}
	})
}

// TestOpenAlbumArt_TimesOut: a server that stalls for ever ends at artTimeout.
func TestOpenAlbumArt_TimesOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		root := &upnptest.Node{Children: []*upnptest.Node{
			{Title: "Track", Content: content(10, 1), AlbumArtURI: "/art/slow.jpg", ArtContent: content(4096, 1)},
		}}
		s, f := dialMem(t, root, WithTimeouts(0, 0, 2*time.Hour))
		s.Lock()
		s.ArtStall = 2 * time.Hour
		s.Unlock()
		start := time.Now()
		_, err := f.OpenAlbumArt(t.Context(), "Track.mp3")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OpenAlbumArt = %v, want DeadlineExceeded", err)
		}
		if got := time.Since(start); got != artTimeout {
			t.Errorf("returned after %v, want %v", got, artTimeout)
		}
	})
}
