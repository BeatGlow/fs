package nfs_test

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs"
)

// Importing the package registers the nfs scheme. The whole URL path is the
// export. The example needs a server, so it has no output.
func Example_open() {
	ctx := context.Background()
	fsys, err := fs.Open(ctx, "nfs://nas.example/srv/music?vers=4.1,4.0")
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

// Dial mounts the export. The identity is the AUTH_SYS user and groups the
// server sees.
func ExampleDial() {
	ctx := context.Background()
	fsys, err := nfs.Dial(ctx, "nfs://nas.example/srv/music",
		nfs.WithIdentity(1000, 1000),
		nfs.WithTimeouts(5*time.Second, 30*time.Second, 0),
	)
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer func() { _ = fsys.Close() }()

	data, err := fsys.ReadFileContext(ctx, "playlists/favourites.m3u")
	if err != nil {
		fmt.Println("read:", err)
		return
	}
	fmt.Printf("%d bytes\n", len(data))
}
