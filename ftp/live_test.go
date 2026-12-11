//go:build live

package ftp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
)

// TestLive runs a short, read-only check against public anonymous FTP
// servers. It is opt-in: build tag live, and the servers in FTP_LIVE_URLS
// (whitespace-separated ftp:// or ftps:// URLs, each naming the directory
// to start from). Nothing else is contacted.
//
// Each server gets one connection at a time and a handful of commands: a
// login, up to four directory listings, a stat and three small ranged
// reads of one file (at most 16 KiB in all). With FTP_LIVE_REPORT set to a
// file name, a Markdown table row per server is appended to it. With
// FTP_LIVE_DEBUG set, the client's debug log goes to stderr.
//
//	FTP_LIVE_URLS="ftp://ftp.example.org/pub" go test -tags live -run TestLive -v ./ftp/
func TestLive(t *testing.T) {
	urls := strings.Fields(os.Getenv("FTP_LIVE_URLS"))
	if len(urls) == 0 {
		t.Skip("FTP_LIVE_URLS is not set")
	}
	var report []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			t.Errorf("%q: %v", raw, err)
			continue
		}
		t.Run(u.Host, func(t *testing.T) {
			row := liveServer(t, u)
			report = append(report, row)
		})
	}
	if name := os.Getenv("FTP_LIVE_REPORT"); name != "" {
		f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // a path the test runner gives
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		for _, r := range report {
			_, _ = fmt.Fprintln(f, r)
		}
	}
}

type liveResult struct {
	server, features, listing, file, notes string
	plain, tls                             string
}

func (r liveResult) row() string {
	esc := func(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
	return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |",
		esc(r.server), esc(r.features), esc(r.plain), esc(r.tls), esc(r.listing), esc(r.file), esc(r.notes))
}

func liveServer(t *testing.T, u *url.URL) string {
	t.Helper()
	res := liveResult{server: u.Host}
	defer func() { t.Log(res.row()) }()

	plain := *u
	q := plain.Query()
	q.Set("tls", "none")
	plain.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	start := time.Now()
	opts := []fs.OpenOption{WithMaxConns(1), WithReads(0, -1)}
	if os.Getenv("FTP_LIVE_DEBUG") != "" {
		opts = append(opts, fs.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	}
	f, err := Dial(ctx, plain.String(), opts...)
	if err != nil {
		res.plain = "dial: " + clipErr(err)
		t.Errorf("Dial: %v", err)
		return res.row()
	}
	defer func() { _ = f.Close() }()
	res.plain = fmt.Sprintf("ok, login %v", time.Since(start).Round(time.Millisecond))

	cn, err := f.c.get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	greet := strings.Join(cn.Greeting().Lines, " ")
	syst := ""
	if r, err := cn.Cmd(ctx, "SYST"); err == nil && r.Class() == 2 {
		syst = r.Msg()
	}
	feat := cn.Features()
	keys := make([]string, 0, len(feat))
	for k := range feat {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	f.c.pool.Put(cn)
	res.server = fmt.Sprintf("%s (%s; SYST %s)", u.Host, clip(greet, 60), clip(syst, 30))
	res.features = clip(strings.Join(keys, " "), 120)
	if len(keys) == 0 {
		res.features = "no FEAT"
	}

	how := "LIST"
	if feat.Has("MLST") {
		how = "MLSD"
	}
	file, info, listing, err := liveWalk(ctx, f, how)
	res.listing = listing
	if err != nil {
		t.Errorf("walk: %v", err)
		res.notes = clipErr(err)
		return res.row()
	}
	if file == "" {
		res.file = "no file found"
		return res.row()
	}
	res.file, err = liveRead(ctx, f, file, info)
	if err != nil {
		t.Errorf("read %s: %v", file, err)
		res.notes = clipErr(err)
	}

	if feat.AuthTLS() {
		res.tls = "explicit: " + liveTLS(ctx, u, "explicit") + "; default: " + liveTLS(ctx, u, "")
	} else {
		res.tls = "not offered"
	}
	return res.row()
}

// liveTLS logs in with the given tls= mode ("" for the default) and lists
// the start directory.
func liveTLS(ctx context.Context, u *url.URL, mode string) string {
	v := *u
	q := v.Query()
	if mode != "" {
		q.Set("tls", mode)
	}
	v.RawQuery = q.Encode()
	g, err := Dial(ctx, v.String(), WithMaxConns(1))
	if err != nil {
		return "dial: " + clipErr(err)
	}
	defer func() { _ = g.Close() }()
	if _, err := g.ReadDirContext(ctx, "."); err != nil {
		return "list: " + clipErr(err)
	}
	cn, err := g.c.get(ctx)
	if err != nil {
		return "get: " + clipErr(err)
	}
	defer g.c.pool.Put(cn)
	if cn.Secure() {
		return "ok over TLS"
	}
	return "ok, plain"
}

// liveWalk lists the start directory and, breadth first, up to three more,
// and returns a file of 1 KiB to 64 MiB, or the smallest non-empty one.
// Links are followed with Stat, as a walker of a music library would.
func liveWalk(ctx context.Context, f *FS, how string) (string, gofs.FileInfo, string, error) {
	queue := []string{"."}
	var (
		best     string
		bestInfo gofs.FileInfo
		lists    []string
	)
	for listed := 0; listed < 4 && len(queue) > 0; listed++ {
		dir := queue[0]
		queue = queue[1:]
		start := time.Now()
		ents, err := f.ReadDirContext(ctx, dir)
		if err != nil {
			if listed == 0 {
				return "", nil, "", err
			}
			lists = append(lists, fmt.Sprintf("%s: %s", dir, clipErr(err)))
			continue
		}
		var dirs, files, links, stats int
		for _, e := range ents {
			name := path.Join(dir, e.Name())
			var fi gofs.FileInfo
			switch {
			case e.IsDir():
				dirs++
				if len(queue) < 8 {
					queue = append(queue, name)
				}
				continue
			case e.Type()&gofs.ModeSymlink != 0:
				links++
				if stats >= 4 {
					continue
				}
				stats++
				st, err := f.StatContext(ctx, name)
				if err != nil {
					continue // dangling, or outside the server's root
				}
				if st.IsDir() {
					if len(queue) < 8 {
						queue = append(queue, name)
					}
					continue
				}
				fi = st
			case e.Type().IsRegular():
				files++
				var err error
				if fi, err = e.Info(); err != nil {
					continue
				}
			default:
				continue
			}
			if better(fi, bestInfo) {
				best, bestInfo = name, fi
			}
		}
		lists = append(lists, fmt.Sprintf("%s: %d dirs, %d files, %d links via %s in %v",
			dir, dirs, files, links, how, time.Since(start).Round(time.Millisecond)))
		if bestInfo != nil && bestInfo.Size() >= 1<<10 && bestInfo.Size() <= 64<<20 {
			break
		}
	}
	return best, bestInfo, strings.Join(lists, "; "), nil
}

func better(fi, best gofs.FileInfo) bool {
	good := func(n int64) bool { return n >= 1<<10 && n <= 64<<20 }
	switch {
	case fi.Size() <= 0:
		return false
	case best == nil:
		return true
	case good(fi.Size()) != good(best.Size()):
		return good(fi.Size())
	default:
		return fi.Size() < best.Size()
	}
}

// liveRead stats name and checks three ranged reads against each other:
// the first 4 KiB by ReadAt and by Read, one in the middle and the tail.
func liveRead(ctx context.Context, f *FS, name string, listed gofs.FileInfo) (string, error) {
	fi, err := f.StatContext(ctx, name)
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}
	var notes []string
	if fi.Size() != listed.Size() {
		notes = append(notes, fmt.Sprintf("stat size %d, listed %d", fi.Size(), listed.Size()))
	}
	if d := fi.ModTime().Sub(listed.ModTime()); d > time.Minute || d < -time.Minute {
		notes = append(notes, fmt.Sprintf("stat time %v off the listing", d))
	}
	file, err := f.OpenContext(ctx, name)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	ff := file.(*File)
	size := fi.Size()
	head := min(size, 4096)

	start := time.Now()
	a := make([]byte, head)
	if _, err := ff.ReadAtContext(ctx, a, 0); err != nil && (!errors.Is(err, io.EOF) || size > 4096) {
		return "", fmt.Errorf("ReadAt(0): %w", err)
	}
	first := time.Since(start)
	if size > 8192 {
		mid := make([]byte, 4096)
		if _, err := ff.ReadAtContext(ctx, mid, size/2); err != nil {
			return "", fmt.Errorf("ReadAt(middle): %w", err)
		}
		tail := make([]byte, 256)
		n, err := ff.ReadAtContext(ctx, tail, size-128)
		if n != 128 || !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("ReadAt(end-128) = %d, %w; want 128, EOF", n, err)
		}
	}
	b := make([]byte, head)
	if _, err := ff.SeekContext(ctx, 0, io.SeekStart); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(ff, b); err != nil {
		return "", fmt.Errorf("Read: %w", err)
	}
	if !bytes.Equal(a, b) {
		return "", errors.New("ReadAt and Read disagree on the first bytes")
	}
	out := fmt.Sprintf("%s, %d bytes, first read %v", name, size, first.Round(time.Millisecond))
	if len(notes) > 0 {
		out += " (" + strings.Join(notes, "; ") + ")"
	}
	return out, nil
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func clipErr(err error) string { return clip(err.Error(), 140) }
