package fs

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adrg/xdg"
)

// Limits on what the disk cache reads. The directory is untrusted, so every
// length in an entry file is checked against these before it is used.
const (
	diskMaxFile    = 16 << 20 // largest entry file read or written, in bytes
	diskMaxName    = 4096     // longest name or file system type in an entry
	diskMaxEntries = 1 << 20  // most directory entries in a listing

	diskMagic   = "BGFC"
	diskVersion = 1
	diskHeader  = len(diskMagic) + 1 + sha256.Size // magic, version, checksum
	diskExt     = ".bgc"
	diskTmp     = ".tmp-"
	diskTmpAge  = time.Minute // a leftover temp file older than this is removed
)

const (
	diskKindStat byte = 1
	diskKindDir  byte = 2
)

// DefaultCacheDir returns the directory [NewDiskCache] uses when it is given
// an empty one: "beatglow-fs/metadata" below the user's XDG cache home
// ($XDG_CACHE_HOME, otherwise ~/.cache on Linux, ~/Library/Caches on macOS,
// %LOCALAPPDATA% on Windows). It is "" when no cache home can be found.
func DefaultCacheDir() string {
	if xdg.CacheHome == "" {
		return ""
	}
	return filepath.Join(xdg.CacheHome, "beatglow-fs", "metadata")
}

// NewDiskCache returns a [Cache] that keeps entries as files in dir, using at
// most maxBytes of disk space. An empty dir means [DefaultCacheDir]. The
// directory is created with mode 0700 if it does not exist, and so are its
// missing parents. NewDiskCache returns an error wrapping [ErrInvalid] when
// maxBytes is not positive or no directory can be found, and the file system's
// error when the directory cannot be created or read.
//
// The cache is for metadata only; it never stores file contents. It is read
// only towards the shares: this is the one place where the library writes,
// and it writes below dir only.
//
// # Format
//
// Each entry is one file, named by the hex SHA-256 of its kind, file system
// identity and path, with the extension ".bgc". Files have mode 0600 and are
// written to a temporary file in dir and renamed into place, so a reader sees
// the old file or the new one, never half of one. The file starts with the
// magic "BGFC", a version byte and the SHA-256 of the rest of the file. The
// rest holds the key hash again, the time the entry was stored and the
// metadata (see decodeDiskEntry). Names and identities are not written to disk
// in clear except as the path names inside the metadata itself.
//
// # Untrusted directory
//
// The directory is treated as untrusted input. A file with the cache's name
// pattern that is truncated, larger than 16 MiB, fails its checksum, has a
// wrong version, belongs to another key or has a malformed or oversized field
// is not used and is removed. Symbolic links and directories under the cache's
// names are never followed. Files with other names are left alone, apart from
// leftover temporary files of the cache older than a minute. The checksum
// guards against damage; it does not authenticate. Keep dir private to the
// user, which the default does.
//
// # Bounds
//
// The total size of the files is kept at or below maxBytes by removing the
// entries used least recently first. Use is counted in this process; entries
// found at start are ordered by file modification time. An entry larger than
// maxBytes is not stored.
//
// # Concurrency
//
// The cache is safe for concurrent use in one process. Several processes may
// share a directory: the last writer of an entry wins, an entry another
// process wrote is read when its key is asked for, and a corrupt entry is
// dropped by whoever finds it. The size bound is then enforced per process
// from its own view of the directory, so the total can exceed maxBytes by what
// the others add until the next start.
func NewDiskCache(dir string, maxBytes int64) (Cache, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("fs: disk cache: maxBytes %d: %w", maxBytes, ErrInvalid)
	}
	if dir == "" {
		if dir = DefaultCacheDir(); dir == "" {
			return nil, fmt.Errorf("fs: disk cache: no cache directory: %w", ErrNotExist)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("fs: disk cache: %w", err)
	}
	d := &diskCache{dir: dir, limit: maxBytes, ll: list.New(), items: map[string]*list.Element{}}
	if err := d.scan(); err != nil {
		return nil, fmt.Errorf("fs: disk cache: %w", err)
	}
	return d, nil
}

type diskItem struct {
	file string
	size int64
}

type diskCache struct {
	dir   string
	limit int64

	mu    sync.Mutex
	ll    *list.List // front is the most recently used
	items map[string]*list.Element
	used  int64
}

var _ Cache = (*diskCache)(nil)

// diskKey returns the key hash of an entry and the name of its file.
func diskKey(kind byte, id, name string) ([sha256.Size]byte, string) {
	h := sha256.New()
	h.Write([]byte{kind})
	var n [binary.MaxVarintLen64]byte
	h.Write(n[:binary.PutUvarint(n[:], uint64(len(id)))])
	h.Write([]byte(id))
	h.Write(n[:binary.PutUvarint(n[:], uint64(len(name)))])
	h.Write([]byte(name))
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum, hex.EncodeToString(sum[:]) + diskExt
}

func isDiskFile(name string) bool {
	hexPart, ok := strings.CutSuffix(name, diskExt)
	if !ok || len(hexPart) != 2*sha256.Size {
		return false
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// scan indexes the entry files already in the directory and removes leftover
// temporary files. It does not read file contents.
func (d *diskCache) scan() error {
	des, err := os.ReadDir(d.dir)
	if err != nil {
		return err
	}
	type found struct {
		item diskItem
		mod  time.Time
	}
	var files []found
	for _, de := range des {
		name := de.Name()
		switch {
		case isDiskFile(name):
			if de.Type() != 0 { // symbolic link, directory or other: not ours
				if de.Type()&fs.ModeSymlink != 0 {
					_ = os.Remove(filepath.Join(d.dir, name))
				}
				continue
			}
			fi, err := de.Info()
			if err != nil {
				continue
			}
			files = append(files, found{item: diskItem{file: name, size: fi.Size()}, mod: fi.ModTime()})
		case strings.HasPrefix(name, diskTmp) && de.Type() == 0:
			if fi, err := de.Info(); err == nil && time.Since(fi.ModTime()) > diskTmpAge {
				_ = os.Remove(filepath.Join(d.dir, name))
			}
		}
	}
	// Oldest first, so the oldest ends at the back of the list.
	slices.SortFunc(files, func(a, b found) int {
		if c := a.mod.Compare(b.mod); c != 0 {
			return c
		}
		return strings.Compare(a.item.file, b.item.file)
	})
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range files {
		d.addLocked(f.item)
	}
	d.evictLocked()
	return nil
}

// addLocked records it as the most recently used file, replacing its old size.
func (d *diskCache) addLocked(it diskItem) {
	d.dropLocked(it.file)
	d.items[it.file] = d.ll.PushFront(&it)
	d.used += it.size
}

// dropLocked forgets the file in the index without removing it.
func (d *diskCache) dropLocked(file string) {
	if e, ok := d.items[file]; ok {
		d.used -= e.Value.(*diskItem).size //nolint:forcetypeassert // only *diskItem is stored
		d.ll.Remove(e)
		delete(d.items, file)
	}
}

// evictLocked removes the least recently used files until the cache fits.
func (d *diskCache) evictLocked() {
	for d.used > d.limit {
		last := d.ll.Back()
		if last == nil {
			d.used = 0
			return
		}
		file := last.Value.(*diskItem).file //nolint:forcetypeassert // only *diskItem is stored
		d.dropLocked(file)
		_ = os.Remove(filepath.Join(d.dir, file))
	}
}

// remove drops file from the index and the disk.
func (d *diskCache) remove(file string) {
	d.mu.Lock()
	d.dropLocked(file)
	_ = os.Remove(filepath.Join(d.dir, file))
	d.mu.Unlock()
}

// read returns the decoded entry for the key, or false. A file that cannot be
// trusted is removed.
func (d *diskCache) read(kind byte, id, name string) (diskEntry, bool) {
	key, file := diskKey(kind, id, name)
	p := filepath.Join(d.dir, file)
	fi, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, ErrNotExist) {
			d.mu.Lock()
			d.dropLocked(file)
			d.mu.Unlock()
		}
		return diskEntry{}, false
	}
	if !fi.Mode().IsRegular() || fi.Size() > diskMaxFile {
		if fi.Mode()&fs.ModeSymlink != 0 || fi.Mode().IsRegular() {
			d.remove(file)
		}
		return diskEntry{}, false
	}
	b, err := readLimited(p)
	if err != nil {
		if errors.Is(err, ErrNotExist) {
			return diskEntry{}, false
		}
		d.remove(file)
		return diskEntry{}, false
	}
	e, err := decodeDiskEntry(b)
	if err != nil || e.key != key || e.kind != kind {
		d.remove(file)
		return diskEntry{}, false
	}
	d.mu.Lock()
	if el, ok := d.items[file]; ok {
		d.ll.MoveToFront(el)
	} else {
		d.addLocked(diskItem{file: file, size: int64(len(b))})
		d.evictLocked()
	}
	d.mu.Unlock()
	return e, true
}

// readLimited reads p, which must not be larger than diskMaxFile.
func readLimited(p string) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // a name derived from a hash below the cache directory
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	b, err := io.ReadAll(io.LimitReader(f, diskMaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > diskMaxFile {
		return nil, errBadEntry
	}
	return b, nil
}

// write stores b as the file, replacing any file of that name.
func (d *diskCache) write(file string, b []byte) {
	if len(b) > diskMaxFile || int64(len(b)) > d.limit {
		d.remove(file)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tmp, err := os.CreateTemp(d.dir, diskTmp+"*") // mode 0600
	if err != nil {
		return
	}
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(d.dir, file))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return
	}
	d.addLocked(diskItem{file: file, size: int64(len(b))})
	d.evictLocked()
}

func (d *diskCache) GetStat(id, name string) (FileInfo, time.Time, bool) {
	e, ok := d.read(diskKindStat, id, name)
	if !ok {
		return nil, time.Time{}, false
	}
	return e.info, e.at, true
}

func (d *diskCache) PutStat(id, name string, info FileInfo, at time.Time) {
	if info == nil {
		return
	}
	key, file := diskKey(diskKindStat, id, name)
	d.write(file, encodeDiskEntry(diskEntry{key: key, kind: diskKindStat, at: at, info: newCachedInfo(info)}))
}

func (d *diskCache) GetDir(id, name string) ([]DirEntry, time.Time, bool) {
	e, ok := d.read(diskKindDir, id, name)
	if !ok {
		return nil, time.Time{}, false
	}
	return e.dir, e.at, true
}

func (d *diskCache) PutDir(id, name string, entries []DirEntry, at time.Time) {
	snap, ok := snapshotEntries(context.Background(), entries)
	if !ok || len(snap) > diskMaxEntries {
		return
	}
	key, file := diskKey(diskKindDir, id, name)
	d.write(file, encodeDiskEntry(diskEntry{key: key, kind: diskKindDir, at: at, dir: snap}))
}

func (d *diskCache) Invalidate(id, name string) {
	for _, kind := range []byte{diskKindStat, diskKindDir} {
		_, file := diskKey(kind, id, name)
		d.remove(file)
	}
}

// diskEntry is the decoded content of an entry file.
type diskEntry struct {
	key  [sha256.Size]byte
	kind byte
	at   time.Time
	info cachedInfo // kind diskKindStat
	dir  []DirEntry // kind diskKindDir
}

var errBadEntry = errors.New("fs: malformed cache entry")

// encodeDiskEntry returns the bytes of an entry file:
//
//	magic "BGFC", version (1 byte), SHA-256 of the payload (32 bytes), payload
//
// and the payload is
//
//	key hash (32 bytes), kind (1 byte), stored-at (varint nanoseconds), body
//
// where a stat body is one record and a dir body is a uvarint count followed
// by that many records. A record is
//
//	name (uvarint length, bytes), size (varint), mode (uvarint),
//	seconds (varint), nanoseconds (uvarint), fs type (uvarint length, bytes)
func encodeDiskEntry(e diskEntry) []byte {
	p := make([]byte, 0, 128)
	p = append(p, e.key[:]...)
	p = append(p, e.kind)
	p = binary.AppendVarint(p, e.at.UnixNano())
	if e.kind == diskKindStat {
		p = appendRecord(p, e.info)
	} else {
		p = binary.AppendUvarint(p, uint64(len(e.dir)))
		for _, d := range e.dir {
			fi, _ := d.Info() // cachedEntry never fails
			p = appendRecord(p, newCachedInfo(fi))
		}
	}
	sum := sha256.Sum256(p)
	out := make([]byte, 0, diskHeader+len(p))
	out = append(out, diskMagic...)
	out = append(out, diskVersion)
	out = append(out, sum[:]...)
	return append(out, p...)
}

func appendRecord(p []byte, i cachedInfo) []byte {
	p = binary.AppendUvarint(p, uint64(len(i.name)))
	p = append(p, i.name...)
	p = binary.AppendVarint(p, i.size)
	p = binary.AppendUvarint(p, uint64(i.mode))
	p = binary.AppendVarint(p, i.mod.Unix())
	p = binary.AppendUvarint(p, uint64(i.mod.Nanosecond())) //nolint:gosec // 0 to 999999999
	p = binary.AppendUvarint(p, uint64(len(i.kind)))
	return append(p, i.kind...)
}

// decodeDiskEntry parses an entry file. It never panics and never allocates
// more than a small multiple of len(b); every error wraps errBadEntry.
func decodeDiskEntry(b []byte) (diskEntry, error) {
	var e diskEntry
	if len(b) < diskHeader+sha256.Size+1 || len(b) > diskMaxFile {
		return e, fmt.Errorf("%w: size %d", errBadEntry, len(b))
	}
	if string(b[:len(diskMagic)]) != diskMagic || b[len(diskMagic)] != diskVersion {
		return e, fmt.Errorf("%w: magic or version", errBadEntry)
	}
	p := b[diskHeader:]
	if sum := sha256.Sum256(p); string(sum[:]) != string(b[len(diskMagic)+1:diskHeader]) {
		return e, fmt.Errorf("%w: checksum", errBadEntry)
	}
	r := entryReader{b: p}
	copy(e.key[:], r.bytes(sha256.Size))
	kind := r.bytes(1)
	if r.err != nil {
		return e, r.err
	}
	e.kind = kind[0]
	nanos := r.varint()
	e.at = time.Unix(0, nanos).UTC()
	switch e.kind {
	case diskKindStat:
		e.info = r.record()
	case diskKindDir:
		n := r.uvarint()
		// A record takes at least 6 bytes, which bounds the allocation.
		if n > diskMaxEntries || n > uint64(len(r.b)/6) {
			return diskEntry{}, fmt.Errorf("%w: %d entries", errBadEntry, n)
		}
		e.dir = make([]DirEntry, 0, n)
		for range n {
			info := r.record()
			if r.err != nil {
				break
			}
			if info.name == "." {
				r.err = fmt.Errorf("%w: entry name", errBadEntry)
				break
			}
			e.dir = append(e.dir, cachedEntry{info: info})
		}
	default:
		return diskEntry{}, fmt.Errorf("%w: kind %d", errBadEntry, e.kind)
	}
	if r.err == nil && len(r.b) != 0 {
		r.err = fmt.Errorf("%w: %d trailing bytes", errBadEntry, len(r.b))
	}
	if r.err != nil {
		return diskEntry{}, r.err
	}
	return e, nil
}

// entryReader reads fields from b. After the first error every read returns a
// zero value and err stays set.
type entryReader struct {
	b   []byte
	err error
}

func (r *entryReader) fail(what string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s", errBadEntry, what)
	}
}

func (r *entryReader) bytes(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.b) {
		r.fail("truncated")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *entryReader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.fail("varint")
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *entryReader) varint() int64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Varint(r.b)
	if n <= 0 {
		r.fail("varint")
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *entryReader) str() string {
	n := r.uvarint()
	if n > diskMaxName {
		r.fail("string length")
		return ""
	}
	return string(r.bytes(int(n)))
}

func (r *entryReader) record() cachedInfo {
	var i cachedInfo
	i.name = r.str()
	i.size = r.varint()
	mode := r.uvarint()
	sec := r.varint()
	nsec := r.uvarint()
	i.kind = r.str()
	if r.err != nil {
		return cachedInfo{}
	}
	switch {
	case !fs.ValidPath(i.name) || strings.Contains(i.name, "/"):
		r.fail("name")
	case i.size < 0:
		r.fail("size")
	case mode > uint64(^uint32(0)):
		r.fail("mode")
	case nsec >= 1e9:
		r.fail("nanoseconds")
	}
	if r.err != nil {
		return cachedInfo{}
	}
	i.mode = FileMode(mode)                   //nolint:gosec // checked above to fit 32 bits
	i.mod = time.Unix(sec, int64(nsec)).UTC() //nolint:gosec // checked above to be below 1e9
	return i
}
