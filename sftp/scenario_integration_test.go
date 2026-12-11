//go:build integration

package sftp_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp"
)

// The scenario tests (restart, limits and throughput) use extra containers
// next to the one of integration_test.go (make sftp-integration starts them).
// They take the login, key and root from the SFTP_TEST_* variables of that
// file, and add:
//
//	SFTP_TEST_RESTART_ADDR       host:port of the container the restart tests may restart
//	SFTP_TEST_RESTART_CONTAINER  that container's name for docker restart
//	SFTP_TEST_LIMITS_ADDR        host:port of the sshd that runs sftp-server with flags
//	SFTP_TEST_SCENARIO_KNOWN_HOSTS  known_hosts file with the host keys of those two
//	                             (default SFTP_TEST_KNOWN_HOSTS)
//	SFTP_TEST_THROUGHPUT         set to 1 to run the throughput smoke test

// scenarioEnv is the login of a scenario container at addr, with the key
// and the strict host key check as dialKey uses.
func scenarioEnv(t *testing.T, addrVar string) (e env, addr string) {
	t.Helper()
	e = testEnv(t)
	addr = os.Getenv(addrVar)
	if addr == "" {
		t.Skipf("%s is not set (see test/integration/sftp-limits)", addrVar)
	}
	if e.key == "" {
		t.Skip("SFTP_TEST_KEY is not set")
	}
	e.addr = addr
	e.knownHosts = os.Getenv("SFTP_TEST_SCENARIO_KNOWN_HOSTS")
	if e.knownHosts == "" {
		t.Skip("SFTP_TEST_SCENARIO_KNOWN_HOSTS is not set")
	}
	return e, addr
}

// dialScenario dials the container at the address in addrVar with the key.
func dialScenario(ctx context.Context, t *testing.T, addrVar string, opts ...fs.OpenOption) (*sftp.FS, env) {
	t.Helper()
	e, _ := scenarioEnv(t, addrVar)
	all := append([]fs.OpenOption{sftp.WithIdentity(e.key), sftp.WithKnownHosts(e.knownHosts)}, opts...)
	f, err := sftp.Dial(ctx, e.url(""), all...)
	if err != nil {
		t.Fatalf("Dial %s: %v", e.addr, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, e
}

// docker runs the docker command line and fails the test if it does.
func docker(ctx context.Context, t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil { //nolint:gosec // fixed command, arguments from the tests
		t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
}

// logSink collects the text of slog records from the library.
type logSink struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
