package index_test

import (
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/http/internal/index"
)

// The fixtures below mirror the tree that test/integration/httpvariants
// serves. python.html was written by hand from the server's documented
// output, and nginx_inexact.html from nginx's autoindex_exact_size off
// format; scripts/capture-http-fixtures.sh records the real_* ones.

// real_caddy.json is Caddy 2.10's listing (2.6 to 2.9 send the same bytes),
// real_caddy_2.4.json Caddy 2.4.6's, whose directory names have no trailing
// slash, so only "is_dir" marks them, and real_caddy_1.json Caddy 1.0.5's,
// whose keys are Go field names ("Name", "ModTime", "IsDir").
func TestParseJSON_Caddy(t *testing.T) {
	t.Parallel()
	dmod := utc(2024, 1, 3, 10, 0, 0)
	fmod := utc(2024, 1, 3, 10, 1, 2)
	file := func(name string, size int64) index.Entry {
		return index.Entry{Name: name, Size: size, SizeExact: true, ModTime: fmod, ModTimeKnown: true}
	}
	dir := func(name string) index.Entry {
		return index.Entry{Name: name, Dir: true, ModTime: dmod, ModTimeKnown: true}
	}
	root := []index.Entry{
		dir("dir"), dir("empty"),
		file("big.bin", 5242880), file("big.bin.sha256", 65), file("hello.txt", 13),
		file("with space.txt", 7), file("ünïcödé.txt", 8),
	}
	tests := []struct {
		name string
		in   string
		want []index.Entry
	}{
		{name: "caddy 2.10", in: fixture(t, "real_caddy.json"), want: root},
		{name: "caddy 2.4", in: fixture(t, "real_caddy_2.4.json"), want: root},
		{name: "caddy 1", in: fixture(t, "real_caddy_1.json"), want: root},
		{
			name: "keys in any case",
			in:   `[{"NAME":"d","SIZE":4096,"MOD_TIME":"2024-01-03T10:00:00Z","IS_DIR":true},{"Name":"f","Size":13,"MTime":"2024-01-03T10:01:02Z"}]`,
			want: []index.Entry{dir("d"), file("f", 13)},
		},
		{name: "empty directory is null", in: "null", want: nil},
		{
			name: "fractional seconds and an offset",
			in:   `[{"name":"a","size":1,"mod_time":"2024-01-03T11:01:02.381138011+01:00","is_dir":false}]`,
			want: []index.Entry{{
				Name: "a", Size: 1, SizeExact: true,
				ModTime: time.Date(2024, 1, 3, 10, 1, 2, 381138011, time.UTC), ModTimeKnown: true,
			}},
		},
		{
			name: "is_dir without a slash drops the size",
			in:   `[{"name":"d","size":4096,"mod_time":"2024-01-03T10:00:00Z","is_dir":true}]`,
			want: []index.Entry{dir("d")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := index.ParseJSON(strings.NewReader(tt.in), index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			equalEntries(t, got, tt.want)
		})
	}
}

func TestParseHTML_ServerVariants(t *testing.T) {
	t.Parallel()
	mod := utc(2024, 1, 3, 10, 1, 0)
	dmod := utc(2024, 1, 3, 10, 0, 0)
	inexact := func(name string, size int64) index.Entry {
		return index.Entry{Name: name, Size: size, ModTime: mod, ModTimeKnown: true}
	}
	bare := func(name string) index.Entry { return index.Entry{Name: name} }
	tests := []struct {
		file   string
		dir    string
		flavor index.Flavor
		want   []index.Entry
	}{
		{"nginx_inexact.html", "/pub/", index.FlavorNginx, []index.Entry{
			{Name: "dir", Dir: true, ModTime: dmod, ModTimeKnown: true},
			{Name: "empty", Dir: true, ModTime: dmod, ModTimeKnown: true},
			inexact("big.bin", 5<<20),
			{Name: "big.bin.sha256", Size: 65, SizeExact: true, ModTime: mod, ModTimeKnown: true},
			{Name: "hello.txt", Size: 13, SizeExact: true, ModTime: mod, ModTimeKnown: true},
			{Name: "with space.txt", Size: 7, SizeExact: true, ModTime: mod, ModTimeKnown: true},
			{Name: "ünïcödé.txt", Size: 8, SizeExact: true, ModTime: mod, ModTimeKnown: true},
		}},
		{"python.html", "/", index.FlavorGeneric, []index.Entry{
			bare("big.bin"), bare("big.bin.sha256"),
			{Name: "dir", Dir: true}, {Name: "empty", Dir: true},
			bare("hello.txt"), bare("with space.txt"), bare("ünïcödé.txt"),
		}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, tc.file)), tc.dir, nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor != tc.flavor {
				t.Errorf("flavor = %v, want %v", flavor, tc.flavor)
			}
			equalEntries(t, got, tc.want)
		})
	}
}

// The Caddy HTML page lists names and sizes in a table the parser has no
// flavor for. It must still yield every name and tell directories from
// files, and nothing else (no sort links, no "Go up").
func TestParseHTML_CaddyBrowse(t *testing.T) {
	t.Parallel()
	got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, "real_caddy.html")), "/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("flavor = %v", flavor)
	var names []string
	for _, e := range got {
		name := e.Name
		if e.Dir {
			name += "/"
		}
		names = append(names, name)
	}
	want := "dir/ empty/ big.bin big.bin.sha256 hello.txt with space.txt ünïcödé.txt"
	if strings.Join(names, " ") != want {
		t.Fatalf("entries = %q, want %q", names, want)
	}
}
