package urlopt

import (
	"net/url"
	"testing"
	"time"
)

type benchOptions struct {
	Versions []string      `url:"vers"`
	Timeout  time.Duration `url:"timeout"`
	Dial     time.Duration `url:"dial"`
	MaxRead  int           `url:"maxread"`
	MaxWrite uint32        `url:"maxwrite"`
	UID      uint32        `url:"uid"`
	GID      uint32        `url:"gid"`
	GIDs     []uint32      `url:"gids"`
	Retries  int           `url:"retries"`
	Secure   bool          `url:"secure"`
	Cache    bool          `url:"cache"`
	Name     string        `url:"name"`
	Pass     string        `url:"pass,secret"`
	Ratio    float64       `url:"ratio"`
	Skip     func()
}

func BenchmarkDecode(b *testing.B) {
	q := url.Values{
		"vers":     {"4.2,4.1"},
		"timeout":  {"30s"},
		"dial":     {"5s"},
		"maxread":  {"1048576"},
		"uid":      {"1000"},
		"gid":      {"1000"},
		"gids":     {"4,24,27"},
		"secure":   {""},
		"name":     {"export"},
		"pass":     {"hunter2"},
		"ratio":    {"0.5"},
		"retries":  {"3"},
		"maxwrite": {"65536"},
	}
	b.ReportAllocs()
	for b.Loop() {
		var o benchOptions
		if err := Decode(&o, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeEmpty(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		var o benchOptions
		if err := Decode(&o, nil); err != nil {
			b.Fatal(err)
		}
	}
}
