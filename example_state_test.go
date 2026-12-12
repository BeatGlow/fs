package fs_test

import (
	"context"
	"errors"
	"io"
	"log"
	"time"

	"github.com/BeatGlow/fs"
)

// WithStateFunc reports the connection's state as it changes, and Ping
// checks an idle source. This example needs a server, so it has no output.
func ExampleWithStateFunc() {
	ctx := context.Background()
	fsys, err := fs.Open(ctx, "sftp://alice@nas.local/music",
		fs.WithStateFunc(func(s fs.State, err error) {
			// Runs on a goroutine of its own, one call at a time.
			switch s {
			case fs.StateAuthRequired:
				log.Printf("source needs other credentials: %v", err)
			case fs.StateUnreachable:
				log.Printf("source unreachable: %v", err)
			default:
				log.Printf("source %s", s)
			}
		}))
	if err != nil {
		log.Print(err) // the state function has heard StateClosed
		return
	}
	if c, ok := fsys.(io.Closer); ok {
		// The state function hears StateClosed last.
		defer func() { _ = c.Close() }()
	}

	// Check the source now and then while nothing else is using it.
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := fs.Ping(pctx, fsys); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		log.Printf("ping: %v", err)
	}
}
