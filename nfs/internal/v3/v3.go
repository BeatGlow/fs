package v3

import (
	"context"
	"fmt"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// Dial mounts cfg.Export over NFSv3. version must be "3". A server without
// NFSv3 or MOUNT v3 gives an error wrapping [proto.ErrVersionUnsupported].
func Dial(ctx context.Context, cfg proto.Config, version string) (proto.Backend, error) {
	if version != "3" {
		return nil, fmt.Errorf("v3: unknown version %q", version)
	}
	return nil, fmt.Errorf("v3: not implemented yet: %w", proto.ErrVersionUnsupported)
}
