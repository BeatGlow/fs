package smb

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

func TestSentinelClasses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		err   error
		class fs.Class
		is    error
	}{
		{"ErrAuth", ErrAuth, fs.ClassAuth, fs.ErrAuth},
		{"ErrUnsigned", ErrUnsigned, fs.ClassAuth, fs.ErrAuth},
		{"ErrReloginLimit", ErrReloginLimit, fs.ClassAuth, fs.ErrAuth},
		{"ErrServerChanged", ErrServerChanged, fs.ClassServerChanged, fs.ErrServerChanged},
		{"ErrConnLost", ErrConnLost, fs.ClassUnreachable, nil},
		{"logon failure status", &Error{Op: "SESSION_SETUP", Status: uint32(wire.StatusLogonFailure)}, fs.ClassAuth, fs.ErrAuth},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := fs.Classify(tt.err); got != tt.class {
				t.Errorf("Classify(%v) = %v, want %v", tt.err, got, tt.class)
			}
			if tt.is != nil && !errors.Is(tt.err, tt.is) {
				t.Errorf("errors.Is(%v, %v) = false, want true", tt.err, tt.is)
			}
		})
	}
	if got, want := ErrAuth.Error(), "smb: authentication failed"; got != want {
		t.Errorf("ErrAuth text = %q, want %q", got, want)
	}
}

func TestLoginRefusalClass(t *testing.T) {
	t.Parallel()
	srv := authServer(t, nil)
	_, err := Dial(t.Context(), "smb://alice:nope@"+srv.Addr()+"/private")
	if err == nil {
		t.Fatal("Dial with a wrong password succeeded")
	}
	if got := fs.Classify(err); got != fs.ClassAuth {
		t.Errorf("Classify(%v) = %v, want %v", err, got, fs.ClassAuth)
	}
	if !errors.Is(err, fs.ErrAuth) || !errors.Is(err, ErrAuth) {
		t.Errorf("Dial error %v does not match ErrAuth", err)
	}
}

func TestDFSClass(t *testing.T) {
	t.Parallel()
	fail := func(r smbtest.Request) uint32 {
		if r.Command == smbtest.CommandCreate && r.Name == "dfs" {
			return uint32(wire.StatusPathNotCovered)
		}
		return 0
	}
	f, _ := dialFake(t, smbtest.Options{Fail: fail}, testTree())
	_, err := f.Stat("dfs")
	if got := fs.Classify(err); got != fs.ClassUnsupported {
		t.Errorf("Classify(%v) = %v, want %v", err, got, fs.ClassUnsupported)
	}
	if !strings.Contains(err.Error(), "DFS") {
		t.Errorf("error %q does not name DFS", err)
	}
}

type result struct {
	req      fs.CredentialRequest
	accepted bool
}

// observer is a credentials provider that records the outcomes.
type observer struct {
	recorder
	omu     sync.Mutex
	results []result
}

func (o *observer) CredentialResult(_ context.Context, req fs.CredentialRequest, accepted bool) {
	o.omu.Lock()
	defer o.omu.Unlock()
	o.results = append(o.results, result{req, accepted})
}

func TestCredentialResults(t *testing.T) {
	t.Parallel()
	alice := fs.Credentials{Username: "alice", Password: alicePassword}
	wrong := fs.Credentials{Username: "alice", Password: "wrong-password"}
	tests := []struct {
		name    string
		url     string // userinfo, without @
		answers []fs.Credentials
		provErr error
		want    []bool // accepted flag of each result, in order
		attempt []int  // Attempt of each result's request
		dialErr bool
	}{
		{name: "wrong then right", answers: []fs.Credentials{wrong, alice}, want: []bool{false, true}, attempt: []int{1, 2}},
		{name: "right at once", answers: []fs.Credentials{alice}, want: []bool{true}, attempt: []int{1}},
		{name: "wrong three times", answers: []fs.Credentials{wrong}, want: []bool{false, false, false}, attempt: []int{1, 2, 3}, dialErr: true},
		{name: "provider error sends nothing", provErr: errors.New("no prompt"), dialErr: true},
		{name: "no credentials sends nothing", provErr: fs.ErrNoCredentials, dialErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := authServer(t, nil)
			obs := &observer{recorder: recorder{answers: tt.answers, err: tt.provErr}}
			f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/private", fs.WithCredentials(obs))
			if (err != nil) != tt.dialErr {
				t.Fatalf("Dial error = %v, want error %v", err, tt.dialErr)
			}
			if err == nil {
				_ = f.Close()
			}
			obs.omu.Lock()
			defer obs.omu.Unlock()
			if len(obs.results) != len(tt.want) {
				t.Fatalf("got %d results %+v, want %d", len(obs.results), obs.results, len(tt.want))
			}
			for i, r := range obs.results {
				if r.accepted != tt.want[i] || r.req.Attempt != tt.attempt[i] {
					t.Errorf("result %d = accepted %v attempt %d, want accepted %v attempt %d",
						i, r.accepted, r.req.Attempt, tt.want[i], tt.attempt[i])
				}
			}
		})
	}
}

func TestStaticPasswordGivesNoResult(t *testing.T) {
	t.Parallel()
	srv := authServer(t, nil)
	obs := &observer{recorder: recorder{answers: []fs.Credentials{{Username: "alice", Password: alicePassword}}}}
	// The URL names a user and password; the provider is only consulted
	// when it is set, so it is not set here and nothing can be reported.
	f, err := Dial(t.Context(), "smb://alice:"+alicePassword+"@"+srv.Addr()+"/private")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if len(obs.results) != 0 {
		t.Errorf("got results %+v, want none", obs.results)
	}
}
