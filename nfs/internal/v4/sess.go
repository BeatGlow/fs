package v4

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	"github.com/BeatGlow/fs/nfs/internal/v4/session"
)

// ErrUnsupportedAuth reports that the server wants an authentication
// flavor this client does not offer, for example RPCSEC_GSS (Kerberos).
var ErrUnsupportedAuth = errors.New("v4: server requires an unsupported authentication flavor")

// startSession sets up the client ID and session for 4.1 and later.
func (c *Client) startSession(ctx context.Context) error {
	cfg := session.Config{
		Caller:          session.CallerFunc(c.callOnce),
		Reconnect:       c.tp.reconnect,
		Minor:           c.minor,
		MaxSlots:        c.cfg.MaxInFlight,
		MaxRequestSize:  c.cfg.MaxRecordSize,
		MaxResponseSize: c.cfg.MaxRecordSize,
		CallTimeout:     c.cfg.CallTimeout,
		RetryTimeout:    c.cfg.RetryTimeout,
		Logger:          c.cfg.Logger,
		Hooks:           c.recoveryHooks(),
	}
	s, err := session.Create(ctx, cfg)
	if err != nil {
		if errors.Is(err, session.ErrMinorVersion) {
			return fmt.Errorf("v4: server rejected minor version %d: %w", c.minor, proto.ErrVersionUnsupported)
		}
		var oe *nfs4.OpError
		if errors.As(err, &oe) {
			return c.statusError(oe, "")
		}
		return c.rpcError("EXCHANGE_ID", err)
	}
	c.sess = s
	// A compound carries SEQUENCE and the operations; leave room for both
	// when chunking lookups: PUTFH, three operations per name, SEQUENCE.
	if ops := s.MaxOps(); ops > 0 {
		c.chunk = max(1, min(lookupChunk, (ops-2)/3))
	}
	return nil
}

// recoveryHooks returns the session callbacks. Each one logs a warning. A
// revoked state or a replaced client ID also advances the state epoch, so a
// File opened under the old epoch opens again on its next read. A replaced
// session keeps the epoch, and a failed recovery only logs.
func (c *Client) recoveryHooks() session.Hooks {
	log := func(msg string, attrs ...slog.Attr) {
		c.cfg.Logger.Warn(context.Background(), msg, attrs...)
	}
	return session.Hooks{
		StateRevoked: func(flags uint32) {
			c.epoch.Add(1) // open files open again on their next read
			log("nfs: server revoked state", slog.String("flags", fmt.Sprintf("%#x", flags)))
		},
		SessionReplaced: func() { log("nfs: session replaced") },
		ClientIDReplaced: func() {
			c.epoch.Add(1)
			log("nfs: client ID replaced; open files open again on their next read")
		},
		RecoveryFailed: func(err error) { log("nfs: session recovery failed", slog.Any(logx.KeyErr, err)) },
	}
}

// wrongSec runs after the walk to the export failed with NFS4ERR_WRONGSEC at
// operation index idx (0 is PUTROOTFH, k is the LOOKUP of names[k-1]). It
// asks the server which flavors it accepts there, with SECINFO_NO_NAME for
// the root and SECINFO for a component, and explains the failure.
//
// The client sends one flavor per connection, chosen from the options, so it
// cannot switch: the result is always an error, but one that says what to
// change.
func (c *Client) wrongSec(ctx context.Context, names []string, idx int) error {
	cp := new(nfs4.Compound).PutRootFH()
	where := "the server root"
	if idx == 0 {
		if c.minor > 0 {
			cp.SecInfoNoName(nfs4.SECINFO_STYLE4_CURRENT_FH)
		} else {
			return c.wrongSecErr(where, nil)
		}
	} else {
		for _, n := range names[:idx-1] {
			cp.Lookup(n)
		}
		cp.SecInfo(names[idx-1])
		where = fmt.Sprintf("%q", names[idx-1])
	}
	res, err := c.do(ctx, cp)
	if err != nil {
		return err
	}
	last := cp.Len() - 1
	var flavors []nfs4.Secinfo4
	if idx == 0 {
		flavors, err = res.SecInfoNoName(last)
	} else {
		flavors, err = res.SecInfo(last)
	}
	if err != nil {
		return c.statusError(err, "")
	}
	return c.wrongSecErr(where, flavors)
}

func (c *Client) wrongSecErr(where string, flavors []nfs4.Secinfo4) error {
	var names []string
	var sys, none bool
	for _, f := range flavors {
		switch f.Flavor {
		case nfs4.AUTH_NONE:
			none = true
			names = append(names, "AUTH_NONE")
		case nfs4.AUTH_SYS:
			sys = true
			names = append(names, "AUTH_SYS")
		case nfs4.RPCSEC_GSS:
			names = append(names, "RPCSEC_GSS")
		default:
			names = append(names, fmt.Sprintf("flavor %d", f.Flavor))
		}
	}
	if len(flavors) == 0 {
		return fmt.Errorf("%w: access to %s needs a flavor the server did not list", ErrUnsupportedAuth, where)
	}
	list := strings.Join(slices.Compact(names), ", ")
	switch {
	case sys && c.cfg.Anonymous:
		return fmt.Errorf("%w: %s accepts %s but the client uses AUTH_NONE; disable Anonymous", ErrUnsupportedAuth, where, list)
	case none && !sys && !c.cfg.Anonymous:
		return fmt.Errorf("%w: %s accepts %s but the client uses AUTH_SYS; set Anonymous", ErrUnsupportedAuth, where, list)
	case !sys && !none:
		return fmt.Errorf("%w: %s requires %s, which is not supported (only AUTH_SYS and AUTH_NONE are)", ErrUnsupportedAuth, where, list)
	}
	return fmt.Errorf("%w: %s refused the client's flavor although it lists %s", ErrUnsupportedAuth, where, list)
}
