package fs

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"
)

// slowFS takes delay to answer every Context call, or until ctx is done.
type slowFS struct {
	FS
	delay time.Duration
}

func (s slowFS) wait(ctx context.Context, op, name string) error {
	var done <-chan struct{}
	if ctx != nil {
		done = ctx.Done()
	}
	select {
	case <-time.After(s.delay):
		return nil
	case <-done:
		return &PathError{Op: op, Path: name, Err: ctx.Err()}
	}
}

func (s slowFS) OpenContext(ctx context.Context, name string) (File, error) {
	if err := s.wait(ctx, "open", name); err != nil {
		return nil, err
	}
	f, err := s.FS.OpenContext(ctx, name)
	if err != nil {
		return nil, err
	}
	return slowFile{File: f, s: s}, nil
}

func (s slowFS) StatContext(ctx context.Context, name string) (FileInfo, error) {
	if err := s.wait(ctx, "stat", name); err != nil {
		return nil, err
	}
	return s.FS.StatContext(ctx, name)
}

func (s slowFS) ReadDirContext(ctx context.Context, name string) ([]DirEntry, error) {
	if err := s.wait(ctx, "readdir", name); err != nil {
		return nil, err
	}
	return s.FS.ReadDirContext(ctx, name)
}

func (s slowFS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	if err := s.wait(ctx, "readfile", name); err != nil {
		return nil, err
	}
	return s.FS.ReadFileContext(ctx, name)
}

type slowFile struct {
	File
	s slowFS
}

func (f slowFile) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := f.s.wait(ctx, "read", "f"); err != nil {
		return 0, err
	}
	return f.File.ReadContext(ctx, p)
}

func (f slowFile) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if err := f.s.wait(ctx, "read", "f"); err != nil {
		return 0, err
	}
	return f.File.ReadAtContext(ctx, p, off)
}

func TestWithTimeoutSynctest(t *testing.T) {
	t.Parallel()
	mem := NewMemory(fixtureFiles)
	tests := []struct {
		name     string
		delay    time.Duration
		timeout  time.Duration
		explicit bool // pass context.Background instead of nil
		wantErr  error
	}{
		{"nil ctx times out", time.Hour, time.Second, false, context.DeadlineExceeded},
		{"nil ctx fast enough", time.Millisecond, time.Second, false, nil},
		{"explicit ctx unchanged", time.Hour, time.Second, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := WithTimeout(slowFS{mem, tt.delay}, tt.timeout)
				ctx := noCtx
				if tt.explicit {
					ctx = context.Background()
				}
				_, err := v.StatContext(ctx, "a.txt")
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("StatContext error = %v; want %v", err, tt.wantErr)
				}
				if tt.explicit {
					return
				}
				// Plain methods and files opened through the view get the timeout.
				if _, err := v.Open("a.txt"); !errors.Is(err, tt.wantErr) {
					t.Errorf("Open error = %v; want %v", err, tt.wantErr)
				}
			})
		})
	}
}

func TestWithTimeoutFilesSynctest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		sf, err := WithTimeout(slowFS{NewMemory(fixtureFiles), time.Hour}, time.Second).OpenContext(context.Background(), "a.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sf.Read(make([]byte, 1)); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Read error = %v; want DeadlineExceeded", err)
		}
		if _, err := sf.(io.ReaderAt).ReadAt(make([]byte, 1), 0); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ReadAt error = %v; want DeadlineExceeded", err)
		}
	})
}

func TestWithTimeoutNested(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		slow := slowFS{NewMemory(fixtureFiles), 10 * time.Second}
		// The outer view hands the inner one a context, so the inner timeout
		// never applies and the outer one decides.
		v := WithTimeout(WithTimeout(slow, time.Hour), time.Second)
		if _, err := v.StatContext(noCtx, "a.txt"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("outer 1s error = %v; want DeadlineExceeded", err)
		}
		v = WithTimeout(WithTimeout(slow, time.Second), time.Hour)
		if _, err := v.StatContext(noCtx, "a.txt"); err != nil {
			t.Errorf("outer 1h error = %v; want success", err)
		}
	})
}

func TestWithTimeoutFSTest(t *testing.T) {
	t.Parallel()
	v := WithTimeout(Wrap("w", fstest.MapFS{"a.txt": {Data: []byte("alpha")}, "d/b.txt": {Data: []byte("bee")}}), time.Minute)
	if err := fstest.TestFS(v, "a.txt", "d/b.txt"); err != nil {
		t.Errorf("fstest.TestFS() = %v", err)
	}
	if err := fstest.TestFS(WithTimeout(v, time.Minute), "a.txt", "d/b.txt"); err != nil {
		t.Errorf("fstest.TestFS(nested) = %v", err)
	}
}

// TestTimeoutFileL4ForwardsPreferredReadSize checks that a file opened through
// WithTimeout keeps the read size hint of the underlying file.
func TestTimeoutFileL4ForwardsPreferredReadSize(t *testing.T) {
	t.Parallel()
	hinted := &timeoutFile{File: &scriptFile{preferred: 123456}}
	if got := hinted.PreferredReadSize(); got != 123456 {
		t.Errorf("hinted = %d", got)
	}
	plain := &timeoutFile{File: openMem(t, []byte("x"))}
	if got := plain.PreferredReadSize(); got != 0 {
		t.Errorf("plain = %d", got)
	}
}
