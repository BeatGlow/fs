package davtest

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"sort"
)

// content serves GET and HEAD. [http.ServeContent] implements the range and
// validator rules (RFC 9110 §13, §14): If-Match, If-None-Match,
// If-Unmodified-Since, If-Modified-Since, Range, If-Range, 206 and 416.
func (s *Server) content(_ *http.Request, name string, info fs.FileInfo) *reply {
	if info.IsDir() {
		rp := textReply(http.StatusMethodNotAllowed, "collections cannot be fetched")
		rp.header.Set("Allow", allowed)
		return rp
	}
	data, err := fs.ReadFile(s.root, name)
	if err != nil {
		return textReply(http.StatusInternalServerError, err.Error())
	}
	rp := &reply{content: true, data: data, mod: info.ModTime(), name: name, header: http.Header{}}
	rp.header.Set("ETag", s.fileETag(data, info))
	rp.header.Set("Content-Type", contentType(name, false))
	return rp
}

func (s *Server) fileETag(data []byte, info fs.FileInfo) string {
	sum := sha256.Sum256(data)
	return s.quote(fmt.Sprintf("%x-%x-%d", sum[:6], info.ModTime().UnixNano(), s.salt))
}

func (s *Server) dirETag(name string) string {
	sum := sha256.New()
	entries, _ := fs.ReadDir(s.root, name)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(sum, "%s|%d|%d|%t\n", e.Name(), info.Size(), info.ModTime().UnixNano(), e.IsDir())
	}
	return s.quote(fmt.Sprintf("d%x-%d", sum.Sum(nil)[:6], s.salt))
}

func (s *Server) quote(tag string) string {
	if s.opts.WeakETags {
		return `W/"` + tag + `"`
	}
	return `"` + tag + `"`
}

// change is one entry of the sync-collection log. Each change has its own
// revision, so a truncated reply can resume exactly after its last member.
type change struct {
	rev     int
	path    string
	removed bool
}

// rescan walks the tree, appends the differences to the log and replaces the
// snapshot. The write lock must be held.
func (s *Server) rescan() {
	cur := map[string]string{}
	_ = fs.WalkDir(s.root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return nil //nolint:nilerr // best effort: a vanished entry is just absent
		}
		info, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // see above
		}
		if d.IsDir() {
			cur[p] = "d"
			return nil
		}
		data, _ := fs.ReadFile(s.root, p)
		cur[p] = fmt.Sprintf("f|%d|%d|%x", info.Size(), info.ModTime().UnixNano(), sha256.Sum256(data))
		return nil
	})
	var paths []string
	for p := range cur {
		paths = append(paths, p)
	}
	for p := range s.snap {
		if _, ok := cur[p]; !ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var last string
	for _, p := range paths {
		if p == last {
			continue
		}
		last = p
		sig, now := cur[p]
		if old, was := s.snap[p]; was && now && old == sig {
			continue
		}
		s.rev++
		s.log = append(s.log, change{rev: s.rev, path: p, removed: !now})
	}
	s.snap = cur
}
