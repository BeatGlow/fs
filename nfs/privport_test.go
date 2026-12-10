package nfs

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

func TestPrivilegedPortDialer(t *testing.T) {
	t.Parallel()
	refused := errors.New("connection refused")
	tests := []struct {
		name      string
		results   map[int]error // port -> error; ports not listed connect
		wantPort  int           // port that connected, 0 for an error
		wantErr   string
		wantIs    error
		wantTried []int
	}{
		{"first port free", nil, 1023, "", nil, []int{1023}},
		{"busy ports skipped", map[int]error{1023: syscall.EADDRINUSE, 1022: syscall.EADDRNOTAVAIL}, 1021, "", nil, []int{1023, 1022, 1021}},
		{"no privileges stops at once", map[int]error{1023: syscall.EACCES}, 0, "needs privileges", syscall.EACCES, []int{1023}},
		{"all busy", map[int]error{1023: syscall.EADDRINUSE, 1022: syscall.EADDRINUSE, 1021: syscall.EADDRINUSE}, 0, "no free privileged source port in 1021-1023", syscall.EADDRINUSE, []int{1023, 1022, 1021}},
		{"other errors returned unchanged", map[int]error{1023: refused}, 0, "connection refused", refused, []int{1023}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var tried []int
			var got int
			d := privilegedPortDialer{low: 1021, high: 1023, dialFrom: func(_ context.Context, port int, network, addr string) (net.Conn, error) {
				tried = append(tried, port)
				if network != "tcp" || addr != "srv:2049" {
					t.Errorf("dial(%q, %q)", network, addr)
				}
				if err := tt.results[port]; err != nil {
					return nil, &net.OpError{Op: "dial", Net: network, Err: err}
				}
				got = port
				c, _ := net.Pipe()
				return c, nil
			}}
			conn, err := d.dial(t.Context(), "tcp", "srv:2049")
			if conn != nil {
				_ = conn.Close()
			}
			if got != tt.wantPort {
				t.Errorf("connected from port %d, want %d", got, tt.wantPort)
			}
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("err = %v does not wrap %v", err, tt.wantIs)
			}
			if !slices.Equal(tried, tt.wantTried) {
				t.Errorf("tried ports %v, want %v", tried, tt.wantTried)
			}
		})
	}
}

func TestPrivilegedPortDialerStopsWhenCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	d := privilegedPortDialer{low: 1000, high: 1023, dialFrom: func(context.Context, int, string, string) (net.Conn, error) {
		calls++
		cancel()
		return nil, syscall.EADDRINUSE
	}}
	if _, err := d.dial(ctx, "tcp", "srv:2049"); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Errorf("err = %v after %d calls, want context.Canceled after 1", err, calls)
	}
}

// TestPrivilegedPortDialerRealSocket checks the default dialFrom against a
// local listener, using an unprivileged range so it runs as any user.
func TestPrivilegedPortDialerRealSocket(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // test
	// A second listener holds a port, which the dialer must skip.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close() //nolint:errcheck // test
	port := busy.Addr().(*net.TCPAddr).Port
	accepted := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- -1
			return
		}
		accepted <- c.RemoteAddr().(*net.TCPAddr).Port
		_ = c.Close()
	}()
	d := privilegedPortDialer{low: port - 1, high: port}
	conn, err := d.dial(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Skipf("port %d not free: %v", port-1, err)
	}
	defer conn.Close() //nolint:errcheck // test
	if got := <-accepted; got != port-1 {
		t.Errorf("server saw source port %d, want %d (the held port %d skipped)", got, port-1, port)
	}
}

func TestPrivilegedPortOption(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("nfs://srv/e?privilegedport")
	var cfg proto.Config
	fsys, err := openURL(t.Context(), u, func(_ context.Context, c proto.Config, _ string) (proto.Backend, error) {
		cfg = c
		return newFake(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close() //nolint:errcheck // test
	if cfg.Dialer == nil {
		t.Error("privilegedport did not install a dialer")
	}
	o := Options{PrivilegedPort: true, Dialer: dialFromPortAny}
	if _, err := o.resolved(); err == nil || !strings.Contains(err.Error(), "cannot both be set") {
		t.Errorf("PrivilegedPort with Dialer: err = %v", err)
	}
}

func dialFromPortAny(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialFromPort(ctx, 0, network, addr)
}
