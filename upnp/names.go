package upnp

import (
	"cmp"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BeatGlow/fs/upnp/internal/didl"
	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

// maxNameBytes is the longest entry name, as on most local file systems.
const maxNameBytes = 255

// idPrefix starts a path component that names an object by ID.
const idPrefix = "~id="

// cleanTitle turns a dc:title into a file name base: "/" becomes U+2215
// DIVISION SLASH, control and format characters go (bidi overrides, zero-width
// marks, the byte order mark), the line and paragraph separators become
// spaces, invalid UTF-8 becomes U+FFFD and spaces are trimmed. An empty result, ".", "..", and a name that would read
// as an ID component fall back to a cleaned object ID.
func cleanTitle(title, id string) string {
	s := clean(title)
	if s == "" || s == "." || s == ".." {
		s = clean(id)
		if s == "" || s == "." || s == ".." {
			s = "_"
		}
	}
	if strings.HasPrefix(s, idPrefix) {
		s = "～" + s[1:] // FULLWIDTH TILDE: never read as an ID component
	}
	return s
}

func clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '/':
			return '∕'
		case r == '\u2028' || r == '\u2029':
			return ' '
		case r == '\u200c' || r == '\u200d':
			return r // joiners shape Persian, Indic and emoji text
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// mimeExt maps content formats to file extensions, for resources whose URL
// has none.
var mimeExt = map[string]string{
	"audio/mpeg":       ".mp3",
	"audio/mp3":        ".mp3",
	"audio/flac":       ".flac",
	"audio/x-flac":     ".flac",
	"audio/mp4":        ".m4a",
	"audio/x-m4a":      ".m4a",
	"audio/aac":        ".aac",
	"audio/ogg":        ".ogg",
	"audio/x-ogg":      ".ogg",
	"audio/opus":       ".opus",
	"audio/wav":        ".wav",
	"audio/x-wav":      ".wav",
	"audio/l16":        ".wav",
	"audio/x-aiff":     ".aiff",
	"audio/aiff":       ".aiff",
	"audio/x-ms-wma":   ".wma",
	"audio/x-ape":      ".ape",
	"audio/x-dsf":      ".dsf",
	"audio/x-dff":      ".dff",
	"audio/x-wavpack":  ".wv",
	"video/mp4":        ".mp4",
	"video/x-matroska": ".mkv",
	"video/mpeg":       ".mpg",
	"video/x-msvideo":  ".avi",
	"image/jpeg":       ".jpg",
	"image/png":        ".png",
	"image/gif":        ".gif",
}

// extension returns the file extension for an item's chosen resource: the
// URL path suffix when it looks like one, else from the MIME type, else "".
func extension(resURL *url.URL, mime string) string {
	if resURL != nil {
		if ext := path.Ext(resURL.Path); len(ext) >= 2 && len(ext) <= 6 && alnum(ext[1:]) {
			return strings.ToLower(ext)
		}
	}
	return mimeExt[mime]
}

func alnum(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// splitName returns the base of an entry name and the extension appended
// to it ("" for containers and when the title already ends with ext).
func splitName(base, ext string) (string, string) {
	if ext == "" || len(base) > len(ext) && strings.EqualFold(base[len(base)-len(ext):], ext) {
		return base, ""
	}
	return base, ext
}

// joinName builds "base suffix ext", cutting base so the whole name fits in
// maxNameBytes.
func joinName(base, suffix, ext string) string {
	room := maxNameBytes - len(suffix) - len(ext)
	if room < 1 {
		ext = ""
		room = maxNameBytes - len(suffix)
	}
	return cutName(base, room) + suffix + ext
}

// assignNames gives each entry of one container a unique name. The first
// entry of each name, by object ID, keeps it; the others get " (2)", " (3)"
// and so on before the extension, in object ID order, skipping names already
// taken. The result does not depend on the server's paging order. Each base
// and extension remembers its last suffix, so N entries with one title cost
// O(N) joins instead of O(N²).
func assignNames(ents []*fileInfo) { assignNamesCount(ents) }

// assignNamesCount is assignNames. It returns the number of suffixed names
// it tried, which tests bound to show the work is linear.
func assignNamesCount(ents []*fileInfo) int {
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
	// A suffixed name is built from a stem cut so that the longest suffix
	// fits: joinName then never truncates it, and titles that share their
	// first bytes share a key. Suffixes below next[k] are all taken, because
	// names are never freed.
	type key struct{ stem, ext string }
	digits := len(strconv.Itoa(len(ents) + 2))
	next := make(map[key]int)
	for _, e := range dups {
		ext := e.ext
		room := maxNameBytes - len(" ()") - digits - len(ext)
		if room < 1 {
			ext = ""
			room = maxNameBytes - len(" ()") - digits
		}
		stem := cutName(e.base, room)
		k := key{stem, ext}
		i := max(next[k], 2)
		for ; ; i++ {
			tries++
			n := joinName(stem, " ("+strconv.Itoa(i)+")", ext)
			if !taken[n] {
				taken[n] = true
				e.name = n
				break
			}
		}
		next[k] = i + 1
	}
	return tries
}

// cutName cuts base to at most room bytes on a rune boundary, keeping its
// first rune when even that does not fit.
func cutName(base string, room int) string {
	b := xmlx.TruncateString(base, room)
	if b == "" && base != "" {
		_, size := utf8.DecodeRuneInString(base)
		b = base[:size]
	}
	return b
}

// nameParts returns the base and extension of the entry for o, whose chosen
// resource URL is resURL (nil for containers and items without one).
func nameParts(o *didl.Object, resURL *url.URL, mime string) (string, string) {
	base := cleanTitle(o.Title, o.ID)
	if o.Container {
		return base, ""
	}
	ext := extension(resURL, mime)
	if strings.HasPrefix(o.Class, "object.item.audioItem") && videoMP4Ext[ext] {
		// Some servers (Jellyfin) label MP4 audio as video/quicktime with
		// a .mov URL. A music track is an audio file whatever its label.
		ext = ".m4a"
	}
	return splitName(base, ext)
}

// videoMP4Ext holds the ISO media extensions renamed to .m4a for audio items.
var videoMP4Ext = map[string]bool{".mov": true, ".qt": true, ".mp4": true, ".m4v": true}
