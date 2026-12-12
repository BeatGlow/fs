package fs

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// NewMemoryCache returns a [Cache] that keeps at most maxEntries entries in
// memory and evicts the least recently used one when it is full. A stat result
// counts as one entry. A listing counts as one plus its number of directory
// entries, so the bound also limits memory when directories are large. A
// listing that is larger than maxEntries on its own is not stored. A maxEntries
// below 1 is treated as 1.
//
// The cache is safe for concurrent use.
func NewMemoryCache(maxEntries int) Cache {
	return &memoryCache{
		limit: max(maxEntries, 1),
		ll:    list.New(),
		items: map[memKey]*list.Element{},
	}
}

type memKey struct {
	id, name string
	dir      bool
}

type memItem struct {
	key    memKey
	at     time.Time
	info   cachedInfo
	dir    []DirEntry
	weight int
}

type memoryCache struct {
	limit int

	mu    sync.Mutex
	ll    *list.List // front is the most recently used
	items map[memKey]*list.Element
	used  int
}

var _ Cache = (*memoryCache)(nil)

func (m *memoryCache) get(k memKey) (*memItem, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.items[k]
	if !ok {
		return nil, false
	}
	m.ll.MoveToFront(e)
	return e.Value.(*memItem), true //nolint:forcetypeassert // only *memItem is stored
}

// put stores it, replacing an item with the same key, and evicts to fit.
func (m *memoryCache) put(it *memItem) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeLocked(it.key)
	if it.weight > m.limit {
		return
	}
	m.items[it.key] = m.ll.PushFront(it)
	m.used += it.weight
	for m.used > m.limit {
		last := m.ll.Back()
		m.removeLocked(last.Value.(*memItem).key) //nolint:forcetypeassert // only *memItem is stored
	}
}

func (m *memoryCache) removeLocked(k memKey) {
	e, ok := m.items[k]
	if !ok {
		return
	}
	m.used -= e.Value.(*memItem).weight //nolint:forcetypeassert // only *memItem is stored
	m.ll.Remove(e)
	delete(m.items, k)
}

func (m *memoryCache) GetStat(id, name string) (FileInfo, time.Time, bool) {
	it, ok := m.get(memKey{id: id, name: name})
	if !ok {
		return nil, time.Time{}, false
	}
	return it.info, it.at, true
}

func (m *memoryCache) PutStat(id, name string, info FileInfo, at time.Time) {
	if info == nil {
		return
	}
	m.put(&memItem{key: memKey{id: id, name: name}, at: at, info: newCachedInfo(info), weight: 1})
}

func (m *memoryCache) GetDir(id, name string) ([]DirEntry, time.Time, bool) {
	it, ok := m.get(memKey{id: id, name: name, dir: true})
	if !ok {
		return nil, time.Time{}, false
	}
	return cloneEntries(it.dir), it.at, true
}

func (m *memoryCache) PutDir(id, name string, entries []DirEntry, at time.Time) {
	snap, ok := snapshotEntries(context.Background(), entries)
	if !ok {
		return
	}
	m.put(&memItem{key: memKey{id: id, name: name, dir: true}, at: at, dir: snap, weight: 1 + len(snap)})
}

func (m *memoryCache) Invalidate(id, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeLocked(memKey{id: id, name: name})
	m.removeLocked(memKey{id: id, name: name, dir: true})
}
