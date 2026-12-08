package fs

import (
	"context"
	"testing"
)

// nilSafeOption mimics a protocol Option: a func type whose ApplyOpen must
// tolerate a nil value.
type nilSafeOption func(*int)

func (o nilSafeOption) ApplyOpen(c *OpenConfig) {
	if o == nil {
		return
	}
	c.AddProtocolOption(o, "memory")
}

// TestOpenL1NilTypedOption checks that Open copes with a typed-nil option
// (a nil func value inside a non-nil OpenOption interface).
func TestOpenL1NilTypedOption(t *testing.T) {
	t.Parallel()
	var o nilSafeOption
	f, err := Open(context.Background(), "memory://", o)
	if err != nil || f == nil {
		t.Fatalf("Open = %v, %v", f, err)
	}
}
