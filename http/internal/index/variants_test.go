package index_test

import (
	"strings"
	"testing"

	"github.com/BeatGlow/fs/http/internal/index"
)

// The fixtures below mirror the tree that test/integration/httpvariants
// serves. caddy.* and python.html were written by hand from the servers'
// documented output, and nginx_inexact.html from nginx's autoindex_exact_size
// off format; scripts/capture-http-fixtures.sh records the real_* ones.

func TestParseJSON_Caddy(t *testing.T) {
	t.Parallel()
	got, err := index.ParseJSON(strings.NewReader(fixture(t, "caddy.json")), index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// Caddy names its time "mod_time" and marks directories with a trailing
	// slash and "is_dir"; ParseJSON reads neither time nor sizes of
	// directories, so those entries carry no modification time.
	file := func(name string, size int64) index.Entry {
		return index.Entry{Name: name, Size: size, SizeExact: true}
	}
	dir := func(name string) index.Entry { return index.Entry{Name: name, Dir: true} }
	equalEntries(t, got, []index.Entry{
		dir("dir"), dir("empty"),
		file("big.bin", 5242880), file("big.bin.sha256", 65), file("hello.txt", 13),
		file("with space.txt", 7), file("ünïcödé.txt", 8),
	})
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
	got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, "caddy.html")), "/", nil, index.Limits{})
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
