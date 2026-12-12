package v3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// portmapPort is the well-known port of the portmapper (RFC 1833).
const portmapPort = "111"

// Authentication flavors in a MNT reply (RFC 5531 section 8.2 and RFC 2623).
const (
	flavorNone = 0
	flavorSys  = 1
)

// callService connects to addr, runs fn under the call timeout and closes
// the connection.
func callService(ctx context.Context, cfg proto.Config, addr string, rc sunrpc.Config, fn func(context.Context, *sunrpc.Client) error) error {
	conn, err := dialConn(ctx, cfg, addr)
	if err != nil {
		return err
	}
	rpc := sunrpc.NewClient(conn, rc)
	defer rpc.Close() //nolint:errcheck // Close always returns nil
	if cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.CallTimeout)
		defer cancel()
	}
	return fn(ctx, rpc)
}

// hostAddr returns host:port for the host of cfg.Addr.
func hostAddr(cfg proto.Config, port string) (string, error) {
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return "", fmt.Errorf("v3: address %q: %w", cfg.Addr, err)
	}
	return net.JoinHostPort(host, port), nil
}

// findMountPort asks the portmapper for the TCP port of MOUNT version 3. It
// wraps [proto.ErrVersionUnsupported] when the portmapper has none.
func findMountPort(ctx context.Context, cfg proto.Config) (uint16, error) {
	addr := cfg.PortmapAddr
	if addr == "" {
		var err error
		if addr, err = hostAddr(cfg, portmapPort); err != nil {
			return 0, err
		}
	}
	rc, err := rpcConfig(cfg, nfs3.PMAP_PROG, nfs3.PMAP_VERS, true)
	if err != nil {
		return 0, err
	}
	var port uint16
	err = callService(ctx, cfg, addr, rc, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		port, err = nfs3.Getport(ctx, rpc, nfs3.MOUNT_PROGRAM, nfs3.MOUNT_V3, nfs3.IPPROTO_TCP)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("v3: portmap at %s: %w", addr, err)
	}
	if port == 0 {
		return 0, fmt.Errorf("v3: portmapper at %s has no MOUNT version 3 on TCP: %w", addr, proto.ErrVersionUnsupported)
	}
	return port, nil
}

// mount calls MNT for export and returns the root handle. It checks that
// the export accepts the authentication flavor the options select.
func mount(ctx context.Context, cfg proto.Config, port uint16, export string) ([]byte, error) {
	addr, err := hostAddr(cfg, strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	rc, err := rpcConfig(cfg, nfs3.MOUNT_PROGRAM, nfs3.MOUNT_V3, false)
	if err != nil {
		return nil, err
	}
	var res *nfs3.MountResult
	err = callService(ctx, cfg, addr, rc, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		res, err = nfs3.Mnt(ctx, rpc, export)
		return err
	})
	if err != nil {
		return nil, mountError(export, err)
	}
	if err := checkFlavors(res.AuthFlavors, cfg.Anonymous); err != nil {
		return nil, err
	}
	return bytes.Clone(res.Handle), nil
}

// umount tells the MOUNT service that export is no longer in use. It is
// best effort: it uses a new connection, waits at most the call timeout and
// ignores every failure, because the caller is closing anyway.
func umount(ctx context.Context, cfg proto.Config, port uint16, export string) {
	addr, err := hostAddr(cfg, strconv.Itoa(int(port)))
	if err != nil {
		return
	}
	rc, err := rpcConfig(cfg, nfs3.MOUNT_PROGRAM, nfs3.MOUNT_V3, false)
	if err != nil {
		return
	}
	if cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.CallTimeout)
		defer cancel()
	}
	err = callService(ctx, cfg, addr, rc, func(ctx context.Context, rpc *sunrpc.Client) error {
		return nfs3.Umnt(ctx, rpc, export)
	})
	if err != nil {
		cfg.Logger.Debug(ctx, "nfs: UMNT failed", slog.Any(logx.KeyErr, err))
	}
}

// listExports asks the MOUNT service for its export list.
func listExports(ctx context.Context, cfg proto.Config, port uint16) ([]nfs3.Export, error) {
	addr, err := hostAddr(cfg, strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	rc, err := rpcConfig(cfg, nfs3.MOUNT_PROGRAM, nfs3.MOUNT_V3, false)
	if err != nil {
		return nil, err
	}
	var exports []nfs3.Export
	err = callService(ctx, cfg, addr, rc, func(ctx context.Context, rpc *sunrpc.Client) (err error) {
		exports, err = nfs3.ExportList(ctx, rpc)
		return err
	})
	if err != nil {
		return nil, rpcError("EXPORT", err)
	}
	return exports, nil
}

// checkFlavors reports whether flavors, the list from a MNT reply, contains
// the flavor the client sends: AUTH_SYS, or AUTH_NONE when anonymous. An
// empty list means AUTH_SYS, which is what servers that do not fill it in
// accept.
func checkFlavors(flavors []int32, anonymous bool) error {
	want, wantName := int32(flavorSys), "AUTH_SYS"
	if anonymous {
		want, wantName = flavorNone, "AUTH_NONE"
	}
	offered := flavors
	if len(offered) == 0 {
		offered = []int32{flavorSys}
	}
	if slices.Contains(offered, want) {
		return nil
	}
	names := make([]string, len(offered))
	for i, f := range offered {
		names[i] = flavorName(f)
	}
	return fmt.Errorf("%w: the export accepts %s, the options select %s", ErrUnsupportedAuth, strings.Join(names, ", "), wantName)
}

func flavorName(f int32) string {
	switch f {
	case flavorNone:
		return "AUTH_NONE"
	case flavorSys:
		return "AUTH_SYS"
	case 2:
		return "AUTH_SHORT"
	case 3:
		return "AUTH_DH"
	case 6:
		return "RPCSEC_GSS"
	case 390003:
		return "krb5"
	case 390004:
		return "krb5i"
	case 390005:
		return "krb5p"
	}
	return "flavor " + strconv.Itoa(int(f))
}

// mountError converts a failed MNT. A refusal is a [*proto.StatusError] whose
// status is the errno-style number of the MOUNT status, so fs.ErrNotExist
// and fs.ErrPermission match NOENT and ACCES. The failure of the service to
// speak MOUNT version 3 wraps [proto.ErrVersionUnsupported].
func mountError(export string, err error) error {
	var me *nfs3.MountError
	if errors.As(err, &me) {
		return &proto.StatusError{
			Version: version,
			Op:      me.Op,
			Status:  uint32(me.Status), //nolint:gosec // statuses are small and non-negative
			Name:    export,
			Text:    me.Status.String(),
			Entry:   true,
		}
	}
	return rpcError("MNT", err)
}
