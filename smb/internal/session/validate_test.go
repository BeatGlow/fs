package session

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/ntlm"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

func isValidate(r smbtest.Request) bool {
	return r.Command == uint16(wire.CmdIoctl) && r.CtlCode == wire.FsctlValidateNegotiateInfo
}

// signedSession logs alice in on a 3.0 server with the given Pend hook.
func signedSession(t *testing.T, pend func(smbtest.Request) time.Duration, cfg Config) (*Conn, *Session, *smbtest.Server) {
	t.Helper()
	cfg.Encryption = EncryptOff
	c, srv := dialFake(t, smbtest.Options{
		Dialects: []uint16{0x0300},
		Shares:   testShares,
		Credits:  8,
		Users:    map[string]string{"alice": alice.Password},
		Pend:     pend,
	}, cfg)
	if _, err := c.Negotiate(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, err := c.SessionSetup(t.Context(), ntlm.NewClient(alice, "TEST", "cifs/test"))
	if err != nil {
		t.Fatal(err)
	}
	return c, s, srv
}

// TestValidateNegotiateUnanswered checks that a validation that gets no
// answer closes the connection instead of leaving it unvalidated for the
// next session.
func TestValidateNegotiateUnanswered(t *testing.T) {
	t.Parallel()
	// The test runs in a synctest bubble, so the limits are exact and the
	// login and the tree connect, which the server answers, can't run out
	// of time. The fake server reports the validation as pending, so the
	// call timeout case ends after pendingFactor times its limit.
	tests := []struct {
		name string
		cfg  Config
		ctx  func(context.Context) (context.Context, context.CancelFunc)
	}{
		{name: "call timeout", cfg: Config{CallTimeout: 100 * time.Millisecond}, ctx: context.WithCancel},
		{name: "context ends", ctx: func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 100*time.Millisecond)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				pend := func(r smbtest.Request) time.Duration {
					if isValidate(r) {
						return -1 // never answered
					}
					return 0
				}
				c, s, _ := signedSession(t, pend, tt.cfg)
				ctx, cancel := tt.ctx(t.Context())
				defer cancel()
				if _, err := s.TreeConnect(ctx, "server", "share"); !errors.Is(err, ErrDowngrade) {
					t.Fatalf("TreeConnect = %v, want ErrDowngrade", err)
				}
				select {
				case <-c.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("connection still up after an unvalidated tree connect")
				}
				if _, err := s.TreeConnect(t.Context(), "server", "share"); err == nil {
					t.Error("second TreeConnect on the connection succeeded")
				}
			})
		})
	}
}

// TestValidateNegotiateConcurrent checks that a tree connect that arrives
// while the validation is in flight waits for its verdict. It runs in a
// synctest bubble, so the times it reads are exact.
func TestValidateNegotiateConcurrent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const delay = 400 * time.Millisecond
		pend := func(r smbtest.Request) time.Duration {
			if isValidate(r) {
				return delay
			}
			return 0
		}
		_, s, srv := signedSession(t, pend, Config{})
		const n = 3
		var wg sync.WaitGroup
		took := make([]time.Duration, n)
		errs := make([]error, n)
		start := time.Now()
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = s.TreeConnect(t.Context(), "server", "share")
				took[i] = time.Since(start)
			}()
		}
		wg.Wait()
		for i := range n {
			if errs[i] != nil {
				t.Fatalf("TreeConnect %d: %v", i, errs[i])
			}
			if took[i] < delay {
				t.Errorf("TreeConnect %d returned after %v, before the validation answered", i, took[i])
			}
		}
		validations := 0
		for _, r := range srv.Requests() {
			if isValidate(r) {
				validations++
			}
		}
		if validations != 1 {
			t.Errorf("%d validations sent, want 1", validations)
		}
	})
}
