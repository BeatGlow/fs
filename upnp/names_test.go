package upnp

import (
	"cmp"
	"fmt"
	gofs "io/fs"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/upnp/internal/didl"
)

func TestNamePartsExtension(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		class    string
		resURL   string
		mime     string
		wantBase string
		wantExt  string
	}{
		{"flac url", "object.item.audioItem.musicTrack", "http://h/a/stream.flac?x=1", "audio/flac", "T", ".flac"},
		{"audio labelled quicktime", "object.item.audioItem.musicTrack", "http://h/a/stream.mov?Static=true", "video/quicktime", "T", ".m4a"},
		{"audio labelled video/mp4", "object.item.audioItem.musicTrack", "http://h/a/1", "video/mp4", "T", ".m4a"},
		{"video stays mov", "object.item.videoItem.movie", "http://h/a/stream.mov", "video/quicktime", "T", ".mov"},
		{"audio mp3 unchanged", "object.item.audioItem", "http://h/a/1", "audio/mpeg", "T", ".mp3"},
		{"unknown mime", "object.item.audioItem", "http://h/a/1", "audio/x-unknown", "T", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.resURL)
			if err != nil {
				t.Fatal(err)
			}
			o := &didl.Object{ID: "1", Title: "T", Class: tt.class}
			base, ext := nameParts(o, u, tt.mime)
			if base != tt.wantBase || ext != tt.wantExt {
				t.Errorf("nameParts = %q, %q, want %q, %q", base, ext, tt.wantBase, tt.wantExt)
			}
		})
	}
}

func TestCleanTitle(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		title string
		id    string
		want  string
	}{
		{"plain", "Track", "1", "Track"},
		{"slash", "AC/DC", "1", "AC∕DC"},
		{"control", "a\x00b\x1fc\u0085d", "1", "abcd"},
		{"right-to-left override", "song\u202etxt.exe", "1", "songtxt.exe"},
		{"bidi isolates", "\u2066a\u2067b\u2068c\u2069", "1", "abc"},
		{"zero-width marks", "a\u200bb\u200ee\u200ff", "1", "abef"},
		{"joiners kept", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \U0001F468\u200d\U0001F469", "1", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \U0001F468\u200d\U0001F469"},
		{"byte order mark", "\ufeffTitle", "1", "Title"},
		{"line separator", "a\u2028b", "1", "a b"},
		{"paragraph separator", "a\u2029b", "1", "a b"},
		{"separators at the ends", "\u2028a\u2029", "1", "a"},
		{"only format characters", "\u202e\u200b", "obj", "obj"},
		{"id prefix", "~id=x", "1", "～id=x"},
		{"dot", "..", "1", "1"},
		{"invalid utf-8", "a\xffb", "1", "a�b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := cleanTitle(tt.title, tt.id); got != tt.want {
				t.Errorf("cleanTitle(%q, %q) = %q, want %q", tt.title, tt.id, got, tt.want)
			}
		})
	}
}

// assignNamesQuadratic is the algorithm assignNames replaced: every
// duplicate restarts its suffix search at 2. It returns the suffixed names
// it tried.
func assignNamesQuadratic(ents []*fileInfo) int {
	tries := 0
	order := slices.Clone(ents)
	slices.SortFunc(order, func(a, b *fileInfo) int {
		return cmp.Or(cmp.Compare(a.base+a.ext, b.base+b.ext), cmp.Compare(a.obj.ID, b.obj.ID))
	})
	taken := make(map[string]bool, len(ents))
	var dups []*fileInfo
	for _, e := range order {
		n := joinName(e.base, "", e.ext)
		if taken[n] {
			dups = append(dups, e)
			continue
		}
		taken[n] = true
		e.name = n
	}
	for _, e := range dups {
		for i := 2; ; i++ {
			tries++
			n := joinName(e.base, " ("+strconv.Itoa(i)+")", e.ext)
			if !taken[n] {
				taken[n] = true
				e.name = n
				break
			}
		}
	}
	return tries
}

// TestTriesBoundSeparatesAlgorithms shows that the bound of the linear tests
// tells the old algorithm from the new one.
func TestTriesBoundSeparatesAlgorithms(t *testing.T) {
	t.Parallel()
	const n = 1000
	specs := slices.Repeat([]string{"same|.mp3"}, n)
	if tries := assignNamesQuadratic(infos(specs)); tries <= 2*n {
		t.Errorf("the old algorithm tried %d names, want more than %d", tries, 2*n)
	}
	if tries := assignNamesCount(infos(specs)); tries > 2*n {
		t.Errorf("assignNames tried %d names, want at most %d", tries, 2*n)
	}
}

// infos builds entries from "base|ext" specs; the object ID is the index.
func infos(specs []string) []*fileInfo {
	out := make([]*fileInfo, len(specs))
	for i, s := range specs {
		base, ext, _ := strings.Cut(s, "|")
		out[i] = &fileInfo{base: base, ext: ext, obj: &didl.Object{ID: fmt.Sprintf("%06d", i)}}
	}
	return out
}

func namesOf(ents []*fileInfo) []string {
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.name
	}
	return out
}

func TestAssignNames(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 300)
	tests := []struct {
		name  string
		specs []string
		want  []string // nil: only compare with the old algorithm
	}{
		{"unique", []string{"a|.mp3", "b|.mp3"}, []string{"a.mp3", "b.mp3"}},
		{"duplicates", []string{"a|.mp3", "a|.mp3", "a|.mp3"}, []string{"a.mp3", "a (2).mp3", "a (3).mp3"}},
		// "a (2)" sorts after "a", so the generated suffix of the second "a"
		// meets the real title and moves on to (3).
		{"title looks like a suffix", []string{"a|", "a|", "a (2)|"}, []string{"a", "a (3)", "a (2)"}},
		{"suffix title first", []string{"a (2)|", "a|", "a|", "a|"}, []string{"a (2)", "a", "a (3)", "a (4)"}},
		{"same base other extension", []string{"a|.mp3", "a|.flac", "a|.mp3", "a|.flac"}, []string{"a.mp3", "a.flac", "a (2).mp3", "a (2).flac"}},
		{"container and item", []string{"a|", "a|.mp3", "a|"}, []string{"a", "a.mp3", "a (2)"}},
		{"long names collide after cutting", []string{long + "1|.mp3", long + "2|.mp3", long + "3|.mp3"}, nil},
		{"many", append(slices.Repeat([]string{"t|.mp3"}, 12), "t (5)|.mp3", "t (10).mp3|"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ref := infos(tt.specs), infos(tt.specs)
			assignNames(got)
			assignNamesQuadratic(ref)
			// Long titles are cut shorter than before, so that a suffix
			// never forces a second cut; the others must not change.
			if g, r := namesOf(got), namesOf(ref); len(tt.specs[0]) < 100 && !slices.Equal(g, r) {
				t.Errorf("names = %q, the old algorithm gave %q", g, r)
			}
			if tt.want != nil {
				if g := namesOf(got); !slices.Equal(g, tt.want) {
					t.Errorf("names = %q, want %q", g, tt.want)
				}
			}
			checkNames(t, got)
		})
	}
}

// checkNames fails unless the names are unique, valid and short enough.
func checkNames(t *testing.T, ents []*fileInfo) {
	t.Helper()
	seen := make(map[string]bool, len(ents))
	for _, e := range ents {
		switch {
		case seen[e.name]:
			t.Fatalf("name %q is not unique", e.name)
		case !gofs.ValidPath(e.name):
			t.Fatalf("name %q is not a valid path", e.name)
		case len(e.name) > maxNameBytes:
			t.Fatalf("name %q is %d bytes", e.name, len(e.name))
		}
		seen[e.name] = true
	}
}

// TestAssignNamesLinear names 40000 entries with one title. It counts the
// suffixed names tried instead of timing the call, so load on the machine
// cannot fail it. The old algorithm needs about N²/2 tries.
func TestAssignNamesLinear(t *testing.T) {
	t.Parallel()
	const n = 40000
	ents := infos(slices.Repeat([]string{"same|.mp3"}, n))
	if tries := assignNamesCount(ents); tries > 2*n {
		t.Errorf("assignNames tried %d suffixed names for %d identical titles, want at most %d", tries, n, 2*n)
	}
	checkNames(t, ents)
	if ents[0].name != "same.mp3" || ents[1].name != "same (2).mp3" || ents[n-1].name != "same ("+strconv.Itoa(n)+").mp3" {
		t.Errorf("names start %q, %q and end %q", ents[0].name, ents[1].name, ents[n-1].name)
	}
}

// TestAssignNamesLinearTruncated names entries whose long titles share their
// first 255 bytes, so every suffixed name is cut to the same prefix.
func TestAssignNamesLinearTruncated(t *testing.T) {
	t.Parallel()
	const n = 40000
	pad := strings.Repeat("a", 300)
	// Second variant: first-pass names differ in their last bytes, but the
	// suffixed forms are cut shorter and meet.
	pad2 := strings.Repeat("a", 249)
	tests := []struct {
		name  string
		specs func() []string
	}{
		{"same first 255 bytes", func() []string {
			specs := make([]string, n)
			for i := range specs {
				specs[i] = pad + strconv.Itoa(i) + "|.mp3"
			}
			return specs
		}},
		{"differ only in the cut-off tail", func() []string {
			var specs []string
			for len(specs) < n {
				for c1 := 'a'; c1 <= 'z'; c1++ {
					for c2 := 'a'; c2 <= 'z'; c2++ {
						specs = append(specs, pad2+string(c1)+string(c2)+"|.mp3")
					}
				}
			}
			return specs
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ents := infos(tt.specs())
			if tries := assignNamesCount(ents); tries > 2*len(ents) {
				t.Errorf("assignNames tried %d suffixed names for %d entries, want at most %d", tries, len(ents), 2*len(ents))
			}
			checkNames(t, ents)
		})
	}
}

func FuzzAssignNames(f *testing.F) {
	f.Add("a\x00a\x00a (2)\x00a", ".mp3")
	f.Add("\u202e\x00\u2028\x00~id=1\x00..\x00", "")
	f.Add(strings.Repeat("é", 200)+"\x00"+strings.Repeat("é", 200), ".flac")
	f.Fuzz(func(t *testing.T, titles, ext string) {
		if len(titles) > 1<<12 {
			t.Skip()
		}
		if ext != "" && (len(ext) < 2 || len(ext) > 6 || ext[0] != '.' || !alnum(ext[1:])) {
			ext = ".bin"
		}
		var ents []*fileInfo
		for i, title := range strings.Split(titles, "\x00") {
			id := strconv.Itoa(i)
			base, e := splitName(cleanTitle(title, id), ext)
			ents = append(ents, &fileInfo{base: base, ext: e, obj: &didl.Object{ID: id}})
		}
		assignNames(ents)
		checkNames(t, ents)
	})
}
