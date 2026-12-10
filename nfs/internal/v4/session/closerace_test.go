package session_test

import (
	"errors"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// TestCloseDuringRecoveryDestroysNewSession covers L4: Close runs while a
// recovery is inside CREATE_SESSION. The recovery must not install the new
// session after Close has gone; it destroys it, so nothing is left on the
// server.
func TestCloseDuringRecoveryDestroysNewSession(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	f.failSeq = func(n int, _ *nfs4.SEQUENCE4args) nfs4.Nfsstat4 {
		if n == 2 { // the request after setup: the server lost the session
			return nfs4.NFS4ERR_BADSESSION
		}
		return nfs4.NFS4_OK
	}
	inCreate := make(chan struct{})
	releaseCreate := make(chan struct{})
	f.create = func(n int) nfs4.Nfsstat4 {
		if n == 2 { // the recovery's CREATE_SESSION
			close(inCreate)
			<-releaseCreate
		}
		return nfs4.NFS4_OK
	}
	s := create(t, f, nil)

	doErr := make(chan error, 1)
	go func() {
		_, err := s.Do(t.Context(), putRoot())
		doErr <- err
	}()
	<-inCreate
	if err := s.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	close(releaseCreate)

	if err := <-doErr; !errors.Is(err, session.ErrClosed) {
		t.Errorf("Do during Close = %v, want session.ErrClosed", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := len(f.sessions); n != 0 {
		t.Errorf("%d sessions left on the server after Close, want 0", n)
	}
}
