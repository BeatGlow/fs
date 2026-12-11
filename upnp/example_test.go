package upnp_test

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/upnp"
)

// The URL names the device and the description document; the path selects a
// container by title. The example needs a media server, so it has no output.
func Example_open() {
	ctx := context.Background()
	fsys, err := fs.Open(ctx, "upnp://nas.example:8200/Music?desc=/rootDesc.xml")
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
	fsys, err := upnp.Dial(ctx, "upnp://nas.example:8200/Music",
		upnp.WithDesc("/rootDesc.xml"),
		upnp.WithTimeouts(5*time.Second, 30*time.Second, 0),
		upnp.WithPageSize(200),
	)
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer func() { _ = fsys.Close() }()

	err = fs.WalkDirContext(ctx, fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			fmt.Println(path)
		}
		return err
	})
	if err != nil {
		fmt.Println("walk:", err)
	}
}
