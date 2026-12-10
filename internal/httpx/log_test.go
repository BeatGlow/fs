package httpx

import (
	"context"
	"net/url"
	"testing"

	"github.com/beatglow/fs/internal/logx"
)

// TestDisabledLoggerAllocatesNothing: with no logger configured the warning
// helpers build no attributes.
func TestDisabledLoggerAllocatesNothing(t *testing.T) {
	u, _ := url.Parse("https://user:pw@example.org/x?q=1")
	ctx := context.Background()
	var off logx.Logger
	allocs := testing.AllocsPerRun(100, func() {
		WarnInsecureTLS(ctx, off, u)
		WarnInsecureAuth(ctx, off)
	})
	if allocs != 0 {
		t.Errorf("allocs = %v, want 0", allocs)
	}
}
