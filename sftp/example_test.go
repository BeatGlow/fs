package sftp_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp"
)

// The host key is checked against known_hosts. An application that passes a
// credentials helper with a Trust function decides about unknown and changed
// keys itself; known_hosts stays the store. The example needs a server, so it
// has no output.
func Example_open() {
	helper := fs.NewHelper(fs.Helper{
		Credentials: func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
			// Ask the user here. The password is for the account, or for a
			// key passphrase when req.Realm starts with "key:".
			if req.Attempt > 3 {
				return fs.Credentials{}, fs.ErrNoCredentials
			}
			return fs.Credentials{Username: "alice", Password: os.Getenv("NAS_PASSWORD")}, nil
		},
		Trust: func(_ context.Context, req fs.TrustRequest) (bool, error) {
			if req.Changed {
				return false, nil // a changed key can mean an attack
			}
			// Show req.Fingerprint to the user and return their answer.
			// This example declines.
			return false, nil
		},
	})

	ctx := context.Background()
	fsys, err := fs.Open(ctx, "sftp://alice@nas.example/home/alice/music", fs.WithCredentials(helper))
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

// Dial with a private key file, named explicitly, and a known_hosts file of the application's
// own. A host that is not in the file fails with a [*sftp.HostKeyError].
func ExampleDial() {
	ctx := context.Background()
	fsys, err := sftp.Dial(ctx, "sftp://nas.example/home/alice/music",
		sftp.WithUser("alice"),
		sftp.WithIdentity("/home/alice/.ssh/id_ed25519"),
		sftp.WithKnownHosts("/home/alice/.ssh/known_hosts"),
		sftp.WithHostKeyPolicy(sftp.HostKeyStrict),
		sftp.WithTimeouts(10*time.Second, 30*time.Second, 0, 0),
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
