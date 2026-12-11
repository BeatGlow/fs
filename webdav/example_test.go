package webdav_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav"
)

// webdavs is WebDAV over HTTPS. The credentials provider is asked only when
// the server answers 401. The example needs a server, so it has no output.
func Example_open() {
	login := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "alice", Password: os.Getenv("NAS_PASSWORD")}, nil
	})

	ctx := context.Background()
	fsys, err := fs.Open(ctx, "webdavs://nas.example/dav/music/", fs.WithCredentials(login))
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer func() { _ = fsys.(io.Closer).Close() }()

	entries, err := fsys.ReadDirContext(ctx, ".")
	if err != nil {
		fmt.Println("readdir:", err)
		return
	}
	for _, e := range entries {
		fmt.Println(e.Name(), e.IsDir())
	}
}

func ExampleDial() {
	ctx := context.Background()
	fsys, err := webdav.Dial(ctx, "webdavs://nas.example/dav/music/",
		webdav.WithTimeouts(10*time.Second, 10*time.Second, 30*time.Second, 30*time.Second),
		webdav.WithMaxReadFile(8<<20),
	)
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer func() { _ = fsys.Close() }()

	data, err := fsys.ReadFileContext(ctx, "playlist.m3u")
	if err != nil {
		fmt.Println("read:", err)
		return
	}
	fmt.Printf("%d bytes\n", len(data))
}
