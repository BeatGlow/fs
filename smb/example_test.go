package smb_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb"
)

// The first path element is the share. The client refuses unsigned sessions,
// so a guest login needs the unsigned option. The example needs a server, so
// it has no output.
func Example_open() {
	login := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "alice", Password: os.Getenv("NAS_PASSWORD")}, nil
	})

	ctx := context.Background()
	fsys, err := fs.Open(ctx, "smb://nas.example/music/albums", fs.WithCredentials(login))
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

// Dial with encryption required and the domain of the account.
func ExampleDial() {
	ctx := context.Background()
	fsys, err := smb.Dial(ctx, "smb://nas.example/music",
		smb.WithUser("alice", "WORKGROUP"),
		smb.WithEncryption(smb.EncryptOn),
		smb.WithTimeouts(5*time.Second, 30*time.Second, 0, 0),
		fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "alice", Password: os.Getenv("NAS_PASSWORD")})),
	)
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer func() { _ = fsys.Close() }()

	data, err := fsys.ReadFileContext(ctx, "albums/list.txt")
	if err != nil {
		fmt.Println("read:", err)
		return
	}
	fmt.Printf("%d bytes\n", len(data))
}
