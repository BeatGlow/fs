package discover

import (
	"cmp"
	"context"
	"errors"
	"iter"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover/internal/registry"
	"github.com/BeatGlow/fs/internal/logx"
)

// errNoSources is returned when no backend is available to run.
var errNoSources = errors.New("discover: no discovery source available")

// browser owns the backends, the merge table and every goroutine that feeds
// it. stop ends them all and waits.
type browser struct {
	tbl    *table
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	errs   []error
	alive  int
	failed chan struct{} // closed when every backend has failed
}

// startBrowser resolves opts and starts the backends. Their lifetime is ctx's
// children: stop, or cancelling ctx, ends them.
func startBrowser(ctx context.Context, opts []fs.OpenOption) (*browser, error) {
	o, cfg, err := settings(opts)
	if err != nil {
		return nil, err
	}
	lg := logx.New(cfg.Logger)
	backends := newBackends(o, lg)
	if len(backends) == 0 {
		return nil, errNoSources
	}
	ctx, cancel := context.WithCancel(ctx)
	b := &browser{tbl: newTable(o, cfg), cancel: cancel, alive: len(backends), failed: make(chan struct{})}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.tbl.reap(ctx)
	}()
	for _, be := range backends {
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.run(ctx, be, lg)
		}()
	}
	return b, nil
}

// run runs one backend and records its failure. A backend that stops with
// an error leaves the others running.
func (b *browser) run(ctx context.Context, be registry.Backend, lg logx.Logger) {
	err := be.Run(ctx, b.tbl.apply)
	if err == nil || ctx.Err() != nil {
		return
	}
	lg.Warn(ctx, "discover: source stopped", slog.String("source", string(be.Source())), slog.Any(logx.KeyErr, err))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.errs = append(b.errs, err)
	if b.alive--; b.alive == 0 {
		close(b.failed)
	}
}

// err returns the joined errors of failed backends.
func (b *browser) err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return errors.Join(b.errs...)
}

// stop cancels the backends and waits for every goroutine to end.
func (b *browser) stop() {
	b.cancel()
	b.wg.Wait()
}

// Servers yields servers as they appear, first those already known, until
// ctx is done or the loop breaks. A server that expires and returns is a new
// Server value. If every discovery source fails (for example no usable
// network interface) the sequence yields (nil, err) and ends.
//
// The yielded servers belong to the caller, who closes them with
// [Server.Close]; they stay usable after the loop ends. Options are those of
// [Open]; [fs.WithLogger] is inherited by the servers; [fs.WithCredentials]
// only with [WithDiscoveredCredentials].
func Servers(ctx context.Context, opts ...fs.OpenOption) iter.Seq2[*Server, error] {
	return func(yield func(*Server, error) bool) {
		b, err := startBrowser(ctx, opts)
		if err != nil {
			yield(nil, err)
			return
		}
		defer b.stop()
		seen := map[*Server]bool{}
		for {
			servers, changed := b.tbl.snapshot()
			for _, s := range servers {
				if !seen[s] {
					seen[s] = true
					if !yield(s, nil) {
						return
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-b.failed:
				// No backend is left to add servers, and the loop above
				// handed out everything known.
				yield(nil, b.err())
				return
			}
		}
	}
}

// Scan browses for d (or until ctx is done) and returns the servers found,
// sorted by neighbourhood name. If every source failed it returns the error
// with whatever was found. The servers belong to the caller, who closes
// them.
func Scan(ctx context.Context, d time.Duration, opts ...fs.OpenOption) ([]*Server, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var out []*Server
	var failure error
	for s, err := range Servers(ctx, opts...) {
		if err != nil {
			failure = err
			break
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *Server) int { return cmp.Compare(a.entry, b.entry) })
	return out, failure
}
