package discover

import (
	"slices"
	"testing"

	"github.com/BeatGlow/fs/internal/logx"
)

func TestWithVirtualInterfaces(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts []Option
		want bool
	}{
		{"default", nil, false},
		{"option", []Option{WithVirtualInterfaces()}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var o Options
			for _, opt := range tt.opts {
				opt(&o)
			}
			o.Interfaces = []string{"en0"}
			bc := o.backendConfig(logx.Logger{})
			if o.VirtualInterfaces != tt.want || bc.VirtualInterfaces != tt.want {
				t.Errorf("Options = %v, backendConfig = %v, want %v", o.VirtualInterfaces, bc.VirtualInterfaces, tt.want)
			}
			if !slices.Equal(bc.Interfaces, []string{"en0"}) {
				t.Errorf("backendConfig.Interfaces = %v", bc.Interfaces)
			}
		})
	}
}
