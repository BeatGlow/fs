package ftp

import (
	"context"
	"errors"
	gofs "io/fs"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// TestFileLockWaitEndsWithContext: a caller that waits for a file's lock
// behind another caller's stalled transfer gives up when its own context
// ends, not when the lock frees.
func TestFileLockWaitEndsWithContext(t *testing.T) {
	t.Parallel()
	const (
		stall   = 10 * time.Second
		timeout = time.Second
	)
	tests := []struct {
		name  string
		file  string
		first func(ctx context.Context, f *File) error
		wait  func(ctx context.Context, f *File) error
	}{
		{
			name: "read behind read",
			file: "big.bin",
			first: func(ctx context.Context, f *File) error {
				_, err := f.ReadContext(ctx, make([]byte, 100))
				return err
			},
			wait: func(ctx context.Context, f *File) error {
				_, err := f.ReadContext(ctx, make([]byte, 100))
				return err
			},
		},
		{
			name: "seek behind read",
			file: "big.bin",
			first: func(ctx context.Context, f *File) error {
				_, err := f.ReadContext(ctx, make([]byte, 100))
				return err
			},
			wait: func(ctx context.Context, f *File) error {
				_, err := f.SeekContext(ctx, 5, 0)
				return err
			},
		},
		{
			name: "small file load behind load",
			file: "hello.txt",
			first: func(ctx context.Context, f *File) error {
				_, err := f.ReadAtContext(ctx, make([]byte, 5), 0)
				return err
			},
			wait: func(ctx context.Context, f *File) error {
				_, err := f.ReadAtContext(ctx, make([]byte, 5), 0)
				return err
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var retr atomic.Int32
				srv, dial := memStart(t, testTree(), &ftptest.Options{
					Fault: func(cmd, _ string) *ftptest.Fault {
						if cmd == "RETR" && retr.Add(1) == 1 {
							time.Sleep(stall) // the first transfer stalls before it starts
						}
						return nil
					},
				})
				f := memDial(t, srv, dial, "/")
				of, err := f.Open(tc.file)
				if err != nil {
					t.Fatal(err)
				}
				file := of.(*File)
				defer func() { _ = file.Close() }()

				done := make(chan error, 1)
				go func() { done <- tc.first(context.Background(), file) }()
				synctest.Wait() // the first caller holds the lock, stuck in RETR

				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				start := time.Now()
				err = tc.wait(ctx, file)
				if got := time.Since(start); got != timeout {
					t.Errorf("waiting caller returned after %v, want %v", got, timeout)
				}
				var pe *gofs.PathError
				if !errors.As(err, &pe) || !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("error = %v, want a *PathError wrapping context.DeadlineExceeded", err)
				}
				if err := <-done; err != nil {
					t.Errorf("the first caller failed: %v", err)
				}
			})
		})
	}
}
