package v4

import (
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// TestRPCConfigBoundsReplyArrays covers M1: reply arrays are limited well
// below the xdr default of 65536 elements, yet above the largest COMPOUND
// this client sends.
func TestRPCConfigBoundsReplyArrays(t *testing.T) {
	t.Parallel()
	rc, err := rpcConfig(proto.Config{Anonymous: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := rc.Limits.MaxArray; got != maxReplyArray {
		t.Errorf("rpcConfig MaxArray = %d, want %d", got, maxReplyArray)
	}
	if need := 3*lookupChunk + 1; maxReplyArray < need {
		t.Errorf("maxReplyArray = %d is below the %d results of a full lookup compound", maxReplyArray, need)
	}
}
