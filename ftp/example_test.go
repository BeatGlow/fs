package ftp_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp"
)

// Without a user the login is anonymous. The example needs a server, so it
// has no output.
func Example_open() {
	ctx := context.Background()
	fsys, err := fs.Open(ctx, "ftp://mirror.example/pub")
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

// Dial with mandatory TLS. A login with a password needs TLS, and the
// certificate is verified against the system roots.
func ExampleDial() {
	login := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "alice", Password: os.Getenv("NAS_PASSWORD")}, nil
	})

	ctx := context.Background()
	fsys, err := ftp.Dial(ctx, "ftp://nas.example/music",
		ftp.WithTLS(ftp.TLSExplicit),
		ftp.WithTimeouts(5*time.Second, 30*time.Second, 0, 0),
		fs.WithCredentials(login),
	)
	if err != nil {
		fmt.Println("dial:", err)
		return
	}
	defer func() { _ = fsys.Close() }()

	data, err := fsys.ReadFileContext(ctx, "notes.txt")
	if err != nil {
		fmt.Println("read:", err)
		return
	}
	fmt.Printf("%d bytes\n", len(data))
}
