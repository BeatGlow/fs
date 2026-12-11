package session

import (
	"net"
	"testing"
	"testing/synctest"
)

// blockingClose is a transport whose Close blocks until release is closed,
// which holds Conn.fail between recording the error and closing the
// transport.
type blockingClose struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
}

func (b *blockingClose) Close() error {
	close(b.entered)
	<-b.release
	return b.Conn.Close()
}

// TestFailClosesDoneWithError checks that Done is closed by the time Err
// reports the failure, while the transport is still closing. The smb link
// decides whether to reconnect by looking at Done after a call fails with
// the connection's error. If Done lagged behind, a call made in that window
// would fail with "connection lost" instead of being retried.
func TestFailClosesDoneWithError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		tr := &blockingClose{Conn: a, entered: make(chan struct{}), release: make(chan struct{})}
		c := NewConn(tr, Config{})

		_ = b.Close() // the server hangs up, so the reader fails the connection
		synctest.Wait()

		select {
		case <-tr.entered:
		default:
			t.Fatal("the reader did not close the transport after the server hung up")
		}
		if c.Err() == nil {
			t.Fatal("Err() = nil while the transport is closing")
		}
		select {
		case <-c.Done():
		default:
			t.Error("Done() is still open after Err() reported the failure")
		}

		close(tr.release)
		_ = c.Close()
	})
}
