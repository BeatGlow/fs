package http_test

import (
	"context"
	"fmt"
	"io"
	"testing/fstest"
	"time"

	"personal/fs"
	_ "personal/fs/http" // registers the http and https kinds
	"personal/fs/http/internal/idxtest"
)

// Example_open opens a web server's directory listing through the registry,
// lists it and reads part of a file. The server is a local fake that asks for
// a login, so the example runs offline; with a real mirror the URL would be
// https://mirror.example.org/pub/ and the provider would ask the user.
func Example_open() {
	srv := idxtest.New(fstest.MapFS{
		"README":        {Data: []byte("welcome to the mirror\n"), ModTime: time.Unix(1700000000, 0)},
		"iso/small.iso": {Data: []byte("0123456789abcdef"), ModTime: time.Unix(1700000000, 0)},
	}, idxtest.Options{Digest: &idxtest.Digest{User: "alice", Password: "s3cret"}})
	defer srv.Close()

	// Credentials come from a provider, never from the URL. It is called only
	// when the server asks.
	login := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "alice", Password: "s3cret"}, nil
	})
	ctx := context.Background()
	fsys, err := fs.Open(ctx, srv.URL+"/?format=auto", fs.WithCredentials(login))
	if err != nil {
		fmt.Println("open:", err)
		return
	}

	entries, err := fsys.ReadDirContext(ctx, ".")
	if err != nil {
		fmt.Println("readdir:", err)
		return
	}
	for _, e := range entries {
		fmt.Println(e.Name(), e.IsDir())
	}

	f, err := fsys.OpenContext(ctx, "iso/small.iso")
	if err != nil {
		fmt.Println("open file:", err)
		return
	}
	defer func() { _ = f.Close() }()

	// NewReader binds ctx to the file, so the io interfaces are cancellable.
	r := fs.NewReader(ctx, f)
	buf := make([]byte, 6)
	if _, err := r.ReadAt(buf, 10); err != nil {
		fmt.Println("readat:", err)
		return
	}
	fmt.Printf("%s\n", buf)
	rest, _ := io.ReadAll(io.NewSectionReader(r, 0, 4))
	fmt.Printf("%s\n", rest)

	// Output:
	// README false
	// iso true
	// abcdef
	// 0123
}
