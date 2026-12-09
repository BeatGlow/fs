# Performance of the root package

This note covers the local and composite file systems in the root package
(`Memory`, `Union`, `Mount`, `Root`, the timeout and context wrappers, identity
helpers) and `internal/urlopt`. The numbers come from an Apple M3 Pro with
`GOMAXPROCS=2`, Go 1.27.4.

## Method

Benchmarks live in `bench_test.go` and `internal/urlopt/bench_test.go`. They use
`b.Loop` and `b.ReportAllocs`. Old and new test binaries ran interleaved, six
rounds of `-benchtime 200ms`, inside one window of the shared benchmark lock, and
`benchstat` compared the two files. B/op and allocs/op are deterministic, so they
are the firmest numbers. The machine was busy with other builds, so time/op for
syscall-bound benchmarks (Root) is noisy; the Root changes were re-checked with 20
interleaved samples.

Benchmarks:

| Group | Cases |
|---|---|
| Memory | Open, Stat, StatMiss, ReadDir of 10 and 1000 entries, ReadAt, construction from 10000 files |
| Union (3 layers) | Stat hit in layer 1 and layer 3, miss, deep miss (shadowing check), Open, ReadDir merge of 3x1000 |
| Mount (1, 10, 100 mount points) | Stat and Open through a mount, Stat on the base, ReadDir of a synthesized parent |
| Root (temp dir) | Stat, Open+Read, ReadFile (small and 256 KiB), ReadDir of 100 |
| Wrappers | Stat and Open+Read, plain and `WithTimeout`, with a nil and a real context |
| Other | `NewReader` with `io.Copy`, `Version`, `FileID`, `StatTyped`, `fs.Open` registry lookup, `urlopt.Decode` |

## Results

Medians of six interleaved runs; every row below is significant (p < 0.05) unless marked `~`.

| Benchmark | time/op before | time/op after | B/op before | B/op after | allocs before | allocs after |
|---|---|---|---|---|---|---|
| Mount (100) Stat | 2480 ns | 61 ns | 24 | 0 | 1 | 0 |
| Mount (100) Open | 2468 ns | 75 ns | 104 | 80 | 2 | 1 |
| Mount (100) ReadDir synthesized | 384 µs | 20.6 µs | 39.2 KiB | 27.4 KiB | 727 | 511 |
| Mount (10) Stat | 311 ns | 61 ns | 24 | 0 | 1 | 0 |
| Memory Stat | 27.1 ns | 15.8 ns | 24 | 0 | 1 | 0 |
| Memory Open | 41.6 ns | 30.2 ns | 104 | 80 | 2 | 1 |
| Memory ReadDir, 10 entries | 311 ns | 43 ns | 560 | 160 | 21 | 1 |
| Memory ReadDir, 1000 entries | 30.3 µs | 1.9 µs | 55.1 KiB | 16 KiB | 2001 | 1 |
| Memory construction, 10000 files | 5.56 ms | 3.28 ms | 3.29 MiB | 3.58 MiB | 31020 | 31080 |
| Union ReadDir merge 3x1000 | 274 µs | 72 µs | 532 KiB | 144 KiB | 6050 | 6 |
| Union Stat hit, layer 1 | 53.3 ns | 40.4 ns | 24 | 0 | 1 | 0 |
| Union Stat hit, layer 3 | 225 ns | 189 ns | 168 | 96 | 5 | 2 |
| Union Stat miss | 259 ns | 217 ns | 264 | 192 | 7 | 4 |
| Union Open | 149 ns | 124 ns (~) | 176 | 128 | 4 | 2 |
| Wrapped Stat, nil ctx (plain) | 26.4 ns | 15.5 ns | 24 | 0 | 1 | 0 |
| `WithTimeout` Stat, real ctx | 28.9 ns | 18.4 ns | 24 | 0 | 1 | 0 |
| `WithTimeout` Stat, nil ctx | 219 ns | 204 ns | 296 | 272 | 5 | 4 |
| `Version` (derived token) | 87 ns | 38 ns | 80 | 24 | 5 | 1 |
| `StatTyped` | 42 ns | 31 ns | 56 | 32 | 2 | 1 |
| `NewReader` + `io.Copy` of 1 MiB | 16.8 µs | 18.3 µs (~) | 32920 | 130 | 4 | 2 |
| Root ReadFile, 256 KiB | 66.9 µs | 36.7 µs | 615 KiB | 264 KiB | 28 | 7 |
| Root ReadFile, small | 20.9 µs (~) | 20.2 µs (~) | 1179 | 424 | 9 | 7 |
| Root Open+Read | 20.0 µs (~) | 19.7 µs (~) | 667 | 459 | 8 | 7 |
| `urlopt.Decode`, 13 keys | 3.55 µs | 1.06 µs | 4008 | 416 | 37 | 10 |
| `urlopt.Decode`, no keys | 2.36 µs | 48 ns | 3544 | 160 | 27 | 1 |

Unchanged: Root Stat and ReadDir (system calls dominate), Memory ReadAt and
StatMiss, `FileID`, the registry lookup (`url.Parse` dominates).

## What changed

1. Mount routing (`mount.go`). `route` scanned every mount point and concatenated
   strings per lookup, and `childNames` scanned them again on each operation.
   `newMountFS` now builds a path index and a directory-to-children table. `route`
   tries the name and then its parent directories against the index, longest
   first, then the `.` mount. Cost no longer grows with the number of mounts.
2. Memory (`memory.go`). Each node embeds its `FileInfo` and `DirEntry`, and a
   directory keeps its children as a sorted `[]*memNode`. Stat allocates nothing
   and ReadDir allocates one slice. A paged `ReadDir(n)` no longer rebuilds the
   whole listing per call. Construction drops a `slices.Contains` scan per parent
   that was quadratic in directory size. The price is 8.7% more memory per file
   system, since each node now holds its info and entry.
3. Union merge (`union.go`). Layer listings are merged as sorted runs into a
   presized slice instead of a map plus a sort. A layer that answers unsorted or
   with repeated names is sorted on a copy first, so shadowing is unchanged. A
   test covers that case.
4. urlopt (`internal/urlopt`). The field table is cached per `reflect.Type` in a
   `sync.Map`, so reflection over the struct and tags runs once per type. Only
   successful results are cached. Error order is unchanged.
5. `Version`. `strconv.Append*` into a stack buffer replaces `strings.Builder`.
6. `Reader.WriteTo`. The default 32 KiB buffer comes from a `sync.Pool`. The time
   saving is within noise; the gain is 32 KiB less garbage per copy.
7. Root. `Open` makes one `fstat` instead of two. `ReadFile` sizes its buffer from
   that `FileInfo` and reads the `*os.File` directly. The checks that reject pipes,
   sockets and devices, and all confinement through `os.Root`, are untouched.

## Ideas not taken

| Idea | Reason |
|---|---|
| Cheaper `WithTimeout` for nil contexts | The cost is `context.WithTimeout` (timer, cancel context). A hand-written deadline context would avoid it, but the style guide rules out custom context types and the semantics around `Err` and `Done` are easy to get subtly wrong. |
| Skip `isDirFile` in `timeoutFS.OpenContext` | It costs an extra `fstat` on Root files, but the directory/file split decides which wrapper type is returned, and a single type would make regular files look like `ReadDirFile`. |
| Union shadowing check from the deepest ancestor | One `Stat` instead of one per path element on a miss. It is equivalent only for file systems where a directory's ancestors are directories; Root with symlinks and arbitrary layers make that an assumption, and the shadowing rule is a correctness property. |
| Avoid the second `Stat` in `Union.ReadDir` and the per-layer `Stat` in the merge | Small gain next to the merge itself, and it changes which error a racing layer reports. |
| Pool `PathError` or return a shared miss error | `PathError` carries the caller's path and is compared with `errors.As`; sharing one would be wrong. |
| Speed up `Root.Stat` and `ReadDir` | System calls and `os.Root` path checks dominate; there is nothing to remove without weakening confinement. |
| Pre-size `Memory.nodes` exactly | The directory count is unknown before the walk; `len(files)+1` is already a good lower bound. |
