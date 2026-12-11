package smb

import (
	"context"
	"errors"
	gofs "io/fs"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// warnHandler records the records at Warn and above.
type warnHandler struct {
	mu   *sync.Mutex
	recs *[]slog.Record
}

func newWarnHandler() warnHandler { return warnHandler{mu: new(sync.Mutex), recs: new([]slog.Record)} }

func (h warnHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }

func (h warnHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	*h.recs = append(*h.recs, r)
	return nil
}

func (h warnHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h warnHandler) WithGroup(string) slog.Handler      { return h }

// smb2Records returns the recorded warnings about SMB 2.x. The anonymous
// logins of these tests log a warning about their unsigned session too.
func (h warnHandler) smb2Records() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range *h.recs {
		if strings.Contains(r.Message, "offers only SMB") {
			out = append(out, r)
		}
	}
	return out
}

// TestSMB2Warning checks that SMB 2.x, which is opt-in, gets one warning per
// FS once it is negotiated, also across reconnects, that SMB 3.x gets none,
// and that the default refuses a server that offers only 2.x.
func TestSMB2Warning(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		dialect   uint16
		query     string
		reconnect bool
		want      int
		version   string
		wantErr   string
	}{
		{name: "vers=all, 2.1", dialect: 0x0210, query: "?vers=all", want: 1, version: "2.1"},
		{name: "vers=all, 2.1 after a reconnect", dialect: 0x0210, query: "?vers=all", reconnect: true, want: 1, version: "2.1"},
		{name: "vers=2.1", dialect: 0x0210, query: "?vers=2.1", want: 1, version: "2.1"},
		{name: "vers=all, 2.0.2", dialect: 0x0202, query: "?vers=all", want: 1, version: "2.0.2"},
		{name: "vers=all, 3.1.1", dialect: 0x0311, query: "?vers=all"},
		{name: "default, 3.1.1", dialect: 0x0311},
		{name: "default, 3.1.1 after a reconnect", dialect: 0x0311, reconnect: true},
		{name: "default refuses 2.1", dialect: 0x0210, wantErr: "vers=all"},
		{name: "default refuses 2.0.2", dialect: 0x0202, wantErr: "vers=all"},
		{name: "vers=3.1.1 refuses 2.1", dialect: 0x0210, query: "?vers=3.1.1", wantErr: "vers=all"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newWarnHandler()
			sopts := smbtest.Options{Dialects: []uint16{tt.dialect}, Credits: 64, Shares: map[string]gofs.FS{"share": testTree()}}
			srv, dial := newPipeServer(t, sopts)
			f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share"+tt.query, WithDialer(dial), WithAllowUnsigned(), fs.WithLogger(slog.New(h)))
			if tt.wantErr != "" {
				var se *session.StatusError
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !errors.As(err, &se) {
					t.Fatalf("Dial = %v, want an error with %q wrapping the status", err, tt.wantErr)
				}
				if got := len(h.smb2Records()); got != 0 {
					t.Errorf("%d warnings for a refused server", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			t.Cleanup(func() { _ = f.Close() })
			if _, err := f.Stat("hello.txt"); err != nil {
				t.Fatal(err)
			}
			if tt.reconnect {
				first := f.c.cur
				if n := srv.DropConnections(); n != 1 {
					t.Fatalf("dropped %d connections, want 1", n)
				}
				<-first.conn.Done()
				if _, err := f.Stat("hello.txt"); err != nil {
					t.Fatalf("after the drop: %v", err)
				}
				if f.c.cur.gen != 2 {
					t.Fatalf("generation %d, want 2", f.c.cur.gen)
				}
			}
			recs := h.smb2Records()
			if len(recs) != tt.want {
				t.Fatalf("%d warnings, want %d: %v", len(recs), tt.want, recs)
			}
			if tt.want == 0 {
				return
			}
			var version string
			recs[0].Attrs(func(a slog.Attr) bool {
				if a.Key == logx.KeyVersion {
					version = a.Value.String()
				}
				return true
			})
			if version != tt.version {
				t.Errorf("version attribute %q, want %q", version, tt.version)
			}
		})
	}
}
