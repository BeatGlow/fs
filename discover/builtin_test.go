package discover

import (
	"errors"
	"slices"
	"testing"

	"github.com/beatglow/fs/discover/internal/registry"
)

func TestAllBackendsRegistered(t *testing.T) {
	t.Parallel()
	got := registeredSources()
	want := []Source{Source(registry.MDNS), Source(registry.NetBIOS), Source(registry.SSDP), Source(registry.WSD)}
	if !slices.Equal(got, want) {
		t.Errorf("registeredSources() = %v, want %v", got, want)
	}
}

func TestOrFailed(t *testing.T) {
	t.Parallel()
	errBoom := errors.New("boom")
	b := orFailed[registry.Backend](registry.SSDP, nil, errBoom)
	if b.Source() != registry.SSDP {
		t.Errorf("Source() = %q, want %q", b.Source(), registry.SSDP)
	}
	if err := b.Run(t.Context(), func(registry.Announcement) {}); !errors.Is(err, errBoom) {
		t.Errorf("Run() = %v, want %v", err, errBoom)
	}
}
