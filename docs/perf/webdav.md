# WebDAV performance

Measurements and changes for `webdav` and `webdav/internal/dav`, from the
`perf-webdav` branch. Base commit: `f3fabe0`.

## How it was measured

- Apple M3 Pro, Go 1.27.4, `GOMAXPROCS=2`, one package at a time.
- `-benchtime 200ms`, six runs per benchmark, compared with `benchstat`.
- Old and new binaries ran interleaved inside one locked window, so
  background load from other builds hits both the same way. allocs/op and
  B/op are exact; time/op still moves by 5 to 10% between windows on this
  machine, so read small time deltas as noise.
- The base binary is `f3fabe0` plus the benchmark files only.

## Benchmarks

All use `b.Loop` and `b.ReportAllocs`.

`webdav/internal/dav/bench_test.go`:

| Benchmark | What it does |
|---|---|
| `DecodeApache/{1,100,1500,20000}` | Depth 1 PROPFIND reply shaped like mod_dav: namespaces declared on every response, `lp1`/`lp2` prefixes, a 404 propstat. |
| `DecodeSabre/{1,100,1500,20000}` | Reply shaped like SabreDAV/Nextcloud: one root declaration, `d:` and `oc:` prefixes, indentation, `oc:fileid` and `oc:size` as extra properties. |
| `DecodeSync/{100,1500,20000}` | sync-collection reply: ETag-only members, every fifth one removed, then the sync token. |
| `Resolve/{plain,absolute,escaped,dir,relative}` | `Base.Resolve` on typical and percent-encoded hrefs. |
| `PropfindBody`, `SyncCollectionBody` | The request builders. |
| `ParseDate/{rfc1123gmt,rfc3339,rfc850}` | Date parsing. |

`webdav/bench_test.go` runs the file system against `davtest`: `Dial`,
`Stat`, `ReadDir1500`, `ReadDir1500OC` (with the oc extension), `ReadAt1MiB`,
`ReadSequential` (4 MiB through read-ahead in 32 KiB reads) and
`Changes1000`.

`webdav/bench_canned_test.go` repeats `Stat`, `ReadDir1500`, `ReadAt1MiB`,
`ReadSequential` and `Changes1000` against a server that answers from
prebuilt bodies. The `davtest` numbers include the fake server's work: it
hashes and copies the whole 4 MiB file for every range GET, and walks the
tree for every PROPFIND. That is why `ReadAt1MiB` takes 2.2 ms there and
0.18 ms against the canned server. Use the `Canned*` rows to judge the client.

`BenchmarkDial` dials with linger 0. Without that, closing one connection
per iteration left thousands of sockets in TIME_WAIT and the machine ran out
of loopback ports.

## Results

Base `f3fabe0` against `perf-webdav` HEAD. Only rows that changed are
marked; `~` means no significant difference.

### Decoder and helpers (`webdav/internal/dav`)

| Benchmark | time/op | B/op | allocs/op |
|---|---|---|---|
| DecodeApache/100 | 1020 µs → 842 µs (-17%) | 747 KiB → 372 KiB (-50%) | 20.0k → 10.2k (-49%) |
| DecodeApache/1500 | 15.6 ms → 12.8 ms (-18%) | 10.9 MiB → 5.4 MiB (-51%) | 300k → 153k (-49%) |
| DecodeApache/20000 | 206 ms → 169 ms (-18%) | 145 MiB → 71 MiB (-51%) | 4.00M → 2.04M (-49%) |
| DecodeSabre/1500 | 13.6 ms → 11.5 ms (-15%) | 10.0 MiB → 5.3 MiB (-47%) | 269k → 137k (-49%) |
| DecodeSabre/20000 | 181 ms → 152 ms (-16%) | 133 MiB → 70 MiB (-47%) | 3.58M → 1.82M (-49%) |
| DecodeSync/1500 | 5.09 ms → 4.30 ms (-15%) | 3.8 MiB → 1.8 MiB (-53%) | 107k → 53k (-50%) |
| DecodeSync/20000 | 68.3 ms → 57.2 ms (-16%) | 50.7 MiB → 23.9 MiB (-53%) | 1.42M → 0.71M (-50%) |
| Resolve/plain | 358 ns → 77 ns (-79%) | 384 → 0 | 5 → 0 |
| Resolve/escaped | 937 ns → 194 ns (-79%) | 880 → 112 B (-87%) | 12 → 2 |
| Resolve/dir | 552 ns → 102 ns (-81%) | 528 → 24 B (-95%) | 11 → 1 |
| Resolve/absolute, relative | ~ | ~ | ~ |
| PropfindBody/core | 400 ns → 176 ns (-56%) | 960 → 496 B (-48%) | 6 → 2 |
| PropfindBody/extra | 708 ns → 357 ns (-50%) | 1124 → 672 B (-40%) | 10 → 4 |
| SyncCollectionBody/token | 896 ns → 473 ns (-47%) | 2020 → 736 B (-64%) | 12 → 5 |
| ParseDate/rfc1123gmt | 121 ns → 33 ns (-73%) | 0 | 0 |
| ParseDate/rfc3339 | 225 ns → 28 ns (-87%) | 640 → 0 | 15 → 0 |
| ParseDate/rfc850 | ~ | ~ | ~ |

The small cases (`Decode*/1`) improve by 13 to 17% in time and 43 to 44% in
allocations.

### File system (`webdav`)

| Benchmark | time/op | B/op | allocs/op |
|---|---|---|---|
| CannedReadDir1500 | 17.9 ms → 13.7 ms (-24%) | 12.6 MiB → 6.0 MiB (-52%) | 323k → 160k (-51%) |
| CannedChanges1000 | 6.23 ms → 4.91 ms (-21%) | 4.7 MiB → 2.2 MiB (-53%) | 116k → 55k (-52%) |
| CannedStat | ~ | 21.1 → 18.0 KiB (-15%) | 266 → 199 (-25%) |
| CannedReadSequential | ~ | 981 → 951 KiB (-3%) | 3096 → 2466 (-20%) |
| CannedReadAt1MiB | ~ | ~ | ~ |
| ReadDir1500 (davtest) | 15.2 ms → 12.5 ms (-18%) | 16.5 → 12.1 MiB (-27%) | 266k → 160k (-40%) |
| ReadDir1500OC (davtest) | 17.7 ms → 14.8 ms (-17%) | 20.1 → 15.1 MiB (-25%) | 310k → 187k (-40%) |
| Changes1000 (davtest) | 9.76 ms → 8.06 ms (-17%) | 10.7 → 7.9 MiB (-26%) | 170k → 104k (-39%) |
| Stat (davtest) | ~ | 31.0 → 27.7 KiB (-11%) | 401 → 329 (-18%) |
| ReadSequential (davtest) | ~ | ~ | 3518 → 2902 (-18%) |
| ReadAt1MiB, Dial (davtest) | ~ | ~ | ~ |

`Stat`, `ReadAt1MiB` and `Dial` are dominated by the HTTP round trip, so the
decoder changes barely show in their time.

## What changed

Each item is one commit, with its own benchstat table in the message.

1. `e7ef46c` The decoder's `token` returned an `xml.Token`, which boxed every
   start element (a 56-byte struct) into a new interface value. It returns a
   small `tok` struct instead. About 28% fewer allocations.
2. `e9ebb5d` One reusable scratch buffer for text values, and the first href
   of a response stored inline. 6 to 8% fewer allocations; time unchanged.
3. `a9b8364` `ParseDate` parses the IMF-fixdate form by hand and falls back to
   the layout list for everything else; inputs that start with a digit skip
   the layouts that begin with a day name. `ParseStatus` no longer builds a
   slice with `strings.Fields`. A test compares the new code with the old over
   about 17,000 dates, malformed ones, and a list of Unicode-space status lines.
4. `88eaa14` `infoFor` skips `ParseInt` when `oc:size` is absent. The empty
   string made `ParseInt` allocate a `NumError` per entry.
5. `2d58a97` `Base.Resolve` decodes an absolute path made of plain bytes and
   well-formed escapes in one pass, without `url.Parse` and `ResolveReference`.
   It declines everything unusual and the old code then gives the verdict and
   the message, so every rejection and error text stays the same. A test
   compares both paths over about 100,000 generated hrefs and three bases.
6. `44f81bf` Request bodies are built in one sized buffer. The old code grew a
   `strings.Builder`, used a map to deduplicate names and `fmt.Sprintf` for
   prefixes, and copied the result. The bytes are identical; a test pins them.
7. `638d39c` The decoder reads `RawToken` and resolves namespaces with a small
   scope (`nsScope`) that follows what `Token` does, including its quirks.
   `Token` boxed each start and end element a second time and kept the scope
   in a map. About 23% fewer allocations and 15% less time on the
   Apache-shaped reply. Differential test and fuzz target below.
8. `9d69462` A `Read` served from the read-ahead buffer no longer calls
   `begin`, which created a cancel context, an `AfterFunc` and a closure for
   every call. Closed files, closed file systems and finished contexts still
   take the old path. 19% fewer allocations in `ReadSequential`.

Limits and checks are unchanged: `MaxBytes`, `MaxToken`, `MaxDepth`,
`MaxField`, `MaxResponses`, directive rejection, the charset check and href
containment. The existing tests for each pass without edits.

### Safety net for the two risky changes

- `TestNamespaceScopeMatchesToken` and `FuzzNamespaceScopeMatchesToken` feed
  the same bytes to the new tokenizer and to a copy of the old
  `Token`-based one and compare every token (kind, namespace, local name,
  text) and the class of the final error. The test covers the fixtures,
  namespace edge cases (rebinding, `xmlns=""`, unbound prefixes, `xml:` and
  `xmlns:` names, mismatched end tags) and about 35,000 mutated documents.
  Breaking the scope handling on purpose fails it at once.
- `TestResolveFastPathMatchesSlow` and the two date and status tests do the
  same for the other fast paths.
- Final fuzz runs, 10 s each with `-parallel 1`: `FuzzMultistatus`
  (283k executions) and `FuzzNamespaceScopeMatchesToken` (167k), no failures.
- The WebDAV integration tests pass against Apache (`TestApache*`), and
  `golangci-lint` reports no issues.

## Ideas not taken

- A hand-written XML tokenizer. After the changes above, 90% of the
  decoder's remaining allocations and most of its CPU sit inside
  `encoding/xml` (`rawToken`, `name`, `isName`): one string per element name
  and per end tag, plus a box per token. A tokenizer restricted to the DAV
  subset could be several times faster. It would also have to reproduce every
  well-formedness rule, entity and character check that now protects us from
  hostile servers. The risk is high next to a 15 to 25% gain on replies that
  usually arrive over a network, so it stays out until a real workload shows
  the decoder as the bottleneck.
- Larger read buffer for the decoder. The profile showed most of the
  `ReadDir` CPU in `read(2)` calls of 4 KiB, so a reader that grows from 4 KiB
  to 64 KiB looked promising. Built and measured: no change in time, slightly
  more bytes. The cost is kernel work on the loopback socket and the server's
  chunk size, not the read size. Dropped.
- Pre-sizing `Propstats` to two. Apache sends two propstats, but a
  sync reply and a `Prefer: return=minimal` reply send one, so the change
  added bytes there. Dropped.
- Caching the PROPFIND body per `core`. The body depends only on the
  extensions, so it could be built once. It saves two allocations and about
  190 ns per request of 50 µs or more. Not worth a field.
- Presizing the listing slice and `seen` map in `list`. About 1% of the
  bytes of a 1500-entry listing; no counting hint exists for chunked bodies.
- Parsing numbers, dates and status lines from `[]byte`. Would save the
  string per value (three or four per entry, about 2% of allocations). The
  string conversions are the only reason `text` allocates, and the code gets
  harder to read for the gain.
- A pool for `Response` values. The caller keeps the `*Response`, so
  reuse would need a changed API.

## For the `perf-http` team: hotspots in `internal/httpx`

Read from allocation profiles of the canned `ReadAt1MiB` and `ReadSequential`
runs. Nothing here was edited.

- About 200 allocations and 45 KiB per `ReadAt` or range GET, almost all in
  `httpx.(*Client).Do` and below. `Client.newRequest` allocates 1.7 MB in
  the profile, and `Header.Clone`, `MIMEHeader.Set`, `context.withCancel`,
  `propagateCancel` and `time.newTimer` each show up. A request builder that
  reuses headers and a stall timer that is reset instead of created per
  request should remove a good part.
- `stallBody.Read` made 23,000 allocations in the profile (5% of all
  allocation counts in the run). A `Read` on a body should not allocate in the
  steady state.
- `RangeReader.fetch` accounts for about 37% of the allocation counts in the
  combined `ReadSequential` and `ReadAt1MiB` profile; most of them are the
  request above, once per 256 KiB.
- The per-call `begin` context in `webdav` was ours and is fixed; if
  `httpx.Client.Do` also derives a cancel context per request, one of the two
  layers could share it.
