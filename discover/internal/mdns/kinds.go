package mdns

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BeatGlow/fs/discover/internal/registry"
)

// svcType is one DNS-SD service type we browse.
type svcType struct {
	// name is the service type with domain, lower case: "_smb._tcp.local.".
	name string

	// kind is the file system kind, or "" for the enrichment types.
	kind string

	// enrich is "adisk" or "device-info" for the enrichment types.
	enrich string

	// path and user say whether the TXT keys "path" and "u" apply.
	path, user bool
}

const (
	enrichAdisk  = "adisk"
	enrichDevice = "device-info"
)

var allTypes = []svcType{
	// An SMB URL names the host only: smb://host/ lists every share, and a
	// TXT path= from an unauthenticated responder must not pick the share
	// or folder the user lands in. The key stays an attribute.
	{name: "_smb._tcp.local.", kind: "smb", user: true},
	{name: "_nfs._tcp.local.", kind: "nfs", path: true},
	{name: "_webdav._tcp.local.", kind: "webdav", path: true, user: true},
	{name: "_webdavs._tcp.local.", kind: "webdavs", path: true, user: true},
	{name: "_sftp-ssh._tcp.local.", kind: "sftp", path: true, user: true},
	{name: "_ftp._tcp.local.", kind: "ftp", path: true, user: true},
	{name: "_adisk._tcp.local.", enrich: enrichAdisk},
	{name: "_device-info._tcp.local.", enrich: enrichDevice},
}

// wantedTypes returns the service types to browse for kinds (all when kinds
// is empty). The enrichment types are included whenever a service type is.
func wantedTypes(kinds []string) []svcType {
	if len(kinds) == 0 {
		return slices.Clone(allTypes)
	}
	var out []svcType
	for _, t := range allTypes {
		if t.kind != "" && slices.Contains(kinds, t.kind) {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	for _, t := range allTypes {
		if t.enrich != "" {
			out = append(out, t)
		}
	}
	return out
}

// Limits on TXT data kept per instance.
const (
	maxTXTKeyLen   = 64
	maxTXTEntries  = 64
	maxUserLen     = 64
	maxPathLen     = 1024
	maxAttrValue   = 255
	secretTXTKey   = "p"
	txtKeyUser     = "u"
	txtKeyPath     = "path"
	txtKeyModel    = "model"
	adiskKeyPrefix = "dk"
)

// parseTXT parses DNS-SD TXT strings (RFC 6763 section 6): the first '=' splits
// key from value, a string without '=' is a key with an empty value, keys are
// case-insensitive (stored lower case) and printable ASCII, a repeated key
// keeps its first value, and strings that start with '=' are ignored. At most
// maxEntries entries and maxBytes of key+value bytes are kept.
func parseTXT(strs []string, maxBytes int) map[string]string {
	out := map[string]string{}
	total := 0
	for _, s := range strs {
		if s == "" {
			continue
		}
		key, val, _ := strings.Cut(s, "=")
		if key == "" || len(key) > maxTXTKeyLen || !printableASCII(key) {
			continue
		}
		key = asciiLower(key)
		if _, dup := out[key]; dup {
			continue
		}
		if len(val) > maxAttrValue {
			val = val[:maxAttrValue]
		}
		if len(out) >= maxTXTEntries || total+len(key)+len(val) > maxBytes {
			break
		}
		total += len(key) + len(val)
		out[key] = val
	}
	return out
}

func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// cleanText returns s if it is valid UTF-8 without control characters and at
// most max bytes, else "".
func cleanText(s string, limit int) string {
	if len(s) > limit || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

// txtPath returns a URL path from the TXT "path" value: a leading slash is
// added, and anything with control characters, ".." elements or an
// over-long value is dropped.
func txtPath(v string) string {
	v = cleanText(v, maxPathLen)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	if slices.Contains(strings.Split(v, "/"), "..") {
		return ""
	}
	return v
}

// attrsFrom copies TXT entries worth showing: everything except the
// password key.
func attrsFrom(txt map[string]string) map[string]string {
	out := make(map[string]string, len(txt))
	for k, v := range txt {
		if k == secretTXTKey {
			continue
		}
		out[k] = v
	}
	return out
}

// adiskVolumes extracts the volume names from the dkN entries of an _adisk
// TXT record: "dk0=adVN=Data,adVF=0x82" names volume "Data". The result is
// ordered by N.
func adiskVolumes(txt map[string]string) map[string]string {
	vols := map[string]string{}
	for k, v := range txt {
		if !strings.HasPrefix(k, adiskKeyPrefix) || len(k) == len(adiskKeyPrefix) {
			continue
		}
		for _, f := range strings.Split(v, ",") {
			if name, ok := strings.CutPrefix(f, "adVN="); ok {
				if name = cleanText(name, maxAttrValue); name != "" {
					vols["adisk."+k] = name
				}
			}
		}
	}
	return vols
}

// source is the registry source this backend reports.
const source = registry.MDNS
