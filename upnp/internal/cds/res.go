package cds

import (
	"strings"

	"github.com/BeatGlow/fs/upnp/internal/didl"
)

// PickRes returns the index of the resource a file system reads for o, or
// -1 when no resource can be fetched with HTTP GET. The choice is
// deterministic, so the same bytes come back across runs. In order of
// preference:
//
//  1. protocol "http-get" and a content format that is not a playlist;
//  2. a content format that matches the class (audio/* for an audioItem);
//  3. not converted (the DLNA hint DLNA.ORG_CI=1 marks a transcode);
//  4. the largest size when known, else the highest bitrate;
//  5. document order.
func PickRes(o *didl.Object) int {
	best, bestScore := -1, score{}
	for i := range o.Res {
		s, ok := rate(o, &o.Res[i])
		if !ok {
			continue
		}
		if best < 0 || s.better(bestScore) {
			best, bestScore = i, s
		}
	}
	return best
}

type score struct {
	classMatch bool
	original   bool
	size       int64
	bitrate    int
}

func (s score) better(o score) bool {
	switch {
	case s.classMatch != o.classMatch:
		return s.classMatch
	case s.original != o.original:
		return s.original
	case s.size != o.size:
		return s.size > o.size
	}
	return s.bitrate > o.bitrate
}

func rate(o *didl.Object, r *didl.Res) (score, bool) {
	if r.URL == "" {
		return score{}, false
	}
	pi, err := didl.ParseProtocolInfo(r.ProtocolInfo)
	if err != nil || !strings.EqualFold(pi.Protocol, "http-get") {
		return score{}, false
	}
	mime := pi.MIME()
	if isPlaylist(mime) {
		return score{}, false
	}
	ci, _ := pi.Param("DLNA.ORG_CI")
	return score{
		classMatch: classMatches(o.Class, mime),
		original:   ci != "1",
		size:       r.Size,
		bitrate:    r.Bitrate,
	}, true
}

func isPlaylist(mime string) bool {
	switch mime {
	case "audio/x-mpegurl", "audio/mpegurl", "application/vnd.apple.mpegurl", "application/x-mpegurl", "audio/x-scpls":
		return true
	}
	return strings.HasPrefix(mime, "application/") && strings.HasSuffix(mime, "-playlist")
}

// classMatches reports whether a MIME type fits a upnp:class such as
// "object.item.audioItem.musicTrack".
func classMatches(class, mime string) bool {
	c := strings.ToLower(class)
	switch {
	case strings.HasPrefix(c, "object.item.audioitem"):
		return strings.HasPrefix(mime, "audio/")
	case strings.HasPrefix(c, "object.item.videoitem"):
		return strings.HasPrefix(mime, "video/")
	case strings.HasPrefix(c, "object.item.imageitem"):
		return strings.HasPrefix(mime, "image/")
	}
	return false
}
