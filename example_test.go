package fs_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/BeatGlow/fs"
	_ "github.com/BeatGlow/fs/sftp"
)

func library() *fs.Memory {
	return fs.NewMemory(map[string][]byte{
		"music/a.flac":      []byte("aaaa"),
		"music/live/b.flac": []byte("bbbbbb"),
		"notes.txt":         []byte("hello"),
	})
}

// Open picks the file system from the URL scheme. A protocol package
// registers its scheme when imported. This example uses the memory scheme so
// that it runs without a server; "sftp://nas.example/music" works the same
// way.
func ExampleOpen() {
	fs.RegisterMemory("example-open", library())

	ctx := context.Background()
	fsys, err := fs.Open(ctx, "memory://example-open")
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	entries, err := fsys.ReadDirContext(ctx, "music")
	if err != nil {
		fmt.Println("readdir:", err)
		return
	}
	for _, e := range entries {
		fmt.Println(e.Name(), e.IsDir())
	}

	// Output:
	// a.flac false
	// live true
}

// WithCredentials supplies a provider that is asked only when the server
// demands a login, so the URL needs no password. The provider gets the
// attempt number and returns [fs.ErrNoCredentials] to give up.
func ExampleWithCredentials() {
	login := fs.CredentialsFunc(func(_ context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		if req.Attempt > 1 {
			return fs.Credentials{}, fs.ErrNoCredentials // the first answer was wrong
		}
		return fs.Credentials{Username: "alice", Password: os.Getenv("NAS_PASSWORD")}, nil
	})
	fsys, err := fs.Open(context.Background(), "sftp://nas.example/music", fs.WithCredentials(login))
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer func() { _ = fsys.(io.Closer).Close() }()
}

// WithLogger turns on debug and warning records. Without it nothing is
// logged.
func ExampleWithLogger() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fsys, err := fs.Open(context.Background(), "sftp://nas.example/music", fs.WithLogger(logger))
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer func() { _ = fsys.(io.Closer).Close() }()
}

// WithConfigDir moves the files the library keeps for the user, such as the
// SFTP client's recorded host keys, from [fs.ConfigDir] to a directory the
// application owns.
func ExampleWithConfigDir() {
	dir := filepath.Join(os.TempDir(), "myapp")
	fsys, err := fs.Open(context.Background(), "sftp://nas.example/music", fs.WithConfigDir(dir))
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer func() { _ = fsys.(io.Closer).Close() }()
}

func ExampleWalkDir() {
	err := fs.WalkDir(library(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			fmt.Println(path)
		}
		return nil
	})
	if err != nil {
		fmt.Println("walk:", err)
	}

	// Output:
	// music/a.flac
	// music/live/b.flac
	// notes.txt
}

// WalkDirContext stops when the context ends, which matters on a slow network
// file system.
func ExampleWalkDirContext() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	var n int
	err := fs.WalkDirContext(ctx, library(), "music", func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	})
	fmt.Println(n, err)

	// Output:
	// 2 <nil>
}

// EntryInfoContext reads an entry's size and time. On a network file system
// the listing often carries them already; when it does not, the call asks the
// server and honours the context.
func ExampleEntryInfoContext() {
	ctx := context.Background()
	entries, err := library().ReadDirContext(ctx, "music")
	if err != nil {
		fmt.Println("readdir:", err)
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := fs.EntryInfoContext(ctx, e)
		if err != nil {
			fmt.Println("info:", err)
			return
		}
		fmt.Println(info.Name(), info.Size())
	}

	// Output:
	// a.flac 4
}

// WithTimeout bounds every call on the file system, so a hung server cannot
// block the caller for long.
func ExampleWithTimeout() {
	fsys := fs.WithTimeout(library(), 10*time.Second)
	data, err := fsys.ReadFileContext(context.Background(), "notes.txt")
	fmt.Printf("%s %v\n", data, err)

	// Output:
	// hello <nil>
}

// NewReader binds a context to an open file, so that it works with the io
// package and can be cancelled.
func ExampleNewReader() {
	ctx := context.Background()
	f, err := library().OpenContext(ctx, "notes.txt")
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer func() { _ = f.Close() }()

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, fs.NewReader(ctx, f)); err != nil {
		fmt.Println("copy:", err)
		return
	}
	fmt.Println(buf.String())

	// Output:
	// hello
}

func ExampleSub() {
	sub, err := fs.Sub(library(), "music")
	if err != nil {
		fmt.Println("sub:", err)
		return
	}
	names, _ := fs.Glob(sub, "*/*.flac")
	fmt.Println(names)

	// Output:
	// [live/b.flac]
}

// A MountTable changes while it is in use. This shows a music player adding a
// share and removing it again. The table never closes a source: whoever
// attached it closes it.
func ExampleMountTable_Detach() {
	table := fs.NewMountTable(fs.NewMemory(nil))
	local := fs.NewMemory(map[string][]byte{"a.flac": []byte("aaaa")})
	nas := fs.NewMemory(map[string][]byte{"b.flac": []byte("bbbbbb")})
	for path, src := range map[string]fs.FS{"local": local, "nas": nas} {
		if err := table.Attach(path, src); err != nil {
			fmt.Println("attach:", err)
			return
		}
	}

	data, _ := fs.ReadFile(table, "nas/b.flac")
	fmt.Printf("%s\n", data)

	removed, err := table.Detach("nas")
	if err != nil {
		fmt.Println("detach:", err)
		return
	}
	// removed is the source passed to Attach. The caller closes it once its
	// open files are done.
	if c, ok := removed.(io.Closer); ok {
		_ = c.Close()
	}

	_, err = fs.ReadFile(table, "nas/b.flac")
	fmt.Println(errors.Is(err, fs.ErrNotExist))
	names, _ := fs.Glob(table, "*/*.flac")
	fmt.Println(names)

	// Output:
	// bbbbbb
	// true
	// [local/a.flac]
}
