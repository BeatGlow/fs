# HTTP performance

Measurements for `internal/httpx`, `http` and `http/internal/index`, taken on an Apple M3 Pro
with `GOMAXPROCS=2`. Old and new binaries ran interleaved (six rounds, `-benchtime 200ms`) under
the shared benchmark lock, and `benchstat` compared them. The baseline is the commit that added the
benchmarks, before any optimization.

Time per operation moves with background load on a shared machine. B/op and allocs/op are
deterministic, so read those first. Time deltas below 5% are noise unless they repeat.

## Benchmarks

| File | What it measures |
|---|---|
| `http/internal/index/bench_test.go` | `ParseJSON`, `ParseXML`, `ParseHTML` on the captured nginx and Apache fixtures plus generated 1500- and 20000-entry listings of every flavor; `CleanHref` |
| `internal/httpx/bench_test.go` | challenge parsing, Digest response and header, `ParseHTTPDate`, `ParseETag`, `ParseContentRange`, `LimitBody`, `RangeReader.ReadAt` (64 KiB and 1 MiB) against `httptest`, and the same reader and `Client.Do` against a stub transport that isolates client work |
| `http/bench_test.go` | `Stat`, `ReadDir` of large listings, `ReadAt`, a sequential `Read` through read-ahead and `StatMissing` on a 1500-entry generic listing, against `idxtest` |

The `http` benchmarks serve listings from memory, so they measure the client and not the fake
server's listing generator.

## Results

| Benchmark | time/op | B/op | allocs/op |
|---|---|---|---|
| ParseHTML apachetable-n1500 | 4.10 ms → 2.76 ms (-33%) | 3.85 MiB → 1.07 MiB (-72%) | 98.5k → 55.1k (-44%) |
| ParseHTML lighttpd-n20000 | 58.6 ms → 37.5 ms (-36%) | 70.9 MiB → 17.8 MiB (-75%) | 1376k → 714k (-48%) |
| ParseHTML nginx-n1500 | 1.79 ms → 1.29 ms (-28%) | 1822 KiB → 698 KiB (-62%) | 25.4k → 11.9k (-53%) |
| ParseHTML generic-n20000 | 19.5 ms → 14.9 ms (-24%) | 28.3 MiB → 13.2 MiB (-54%) | 318k → 198k (-38%) |
| ParseJSON n1500 | 941 µs → 684 µs (-27%) | 767 KiB → 504 KiB (-34%) | 24.8k → 4.5k (-82%) |
| ParseJSON n20000 | 13.3 ms → 9.9 ms (-25%) | 13.6 MiB → 10.1 MiB (-25%) | 330k → 60k (-82%) |
| ParseXML n1500 | unchanged | unchanged | unchanged |
| CleanHref | 646 ns → 547 ns (-15%) | 240 → 144 B (-40%) | 10 → 6 (-40%) |
| ParseHTTPDate imf | 124 ns → 20 ns (-84%) | 0 | 0 |
| ClientDoStub | 934 ns → 674 ns (-28%) | 2.38 → 1.95 KiB (-18%) | 17 → 13 (-24%) |
| RangeReaderStub 64 KiB | 2.44 µs → 1.88 µs (-23%) | 3.06 → 2.39 KiB (-22%) | 27 → 18 (-33%) |
| RangeReader ReadAt 1 MiB (httptest) | within noise | 44.9 → 40.6 KiB (-10%) | 178 → 110 (-38%) |
| http ReadDir json-1500 | 1.06 ms → 0.89 ms (-16%) | 950 → 802 KiB (-16%) | 25.2k → 4.7k (-81%) |
| http ReadDir nginxhtml-1500 | 1.78 ms → 1.34 ms (-24%) | 1988 → 861 KiB (-57%) | 27.2k → 12.1k (-56%) |
| http ReadDir generic-20000 | 22.0 ms → 16.1 ms (-27%) | 31.8 → 16.2 MiB (-49%) | 348k → 205k (-41%) |
| http StatMissing ReadDir (1500) | 1.60 ms → 1.24 ms (-22%) | 1886 → 997 KiB (-47%) | 28.3k → 17.7k (-37%) |
| http SequentialRead (4 MiB) | within noise | 4776 → 911 KiB (-81%) | 2382 → 2004 (-16%) |
| http Stat | within noise | 7.97 → 7.54 KiB (-5%) | 96 → 92 (-4%) |

Geomeans over each package: index time -23%, B/op -49%, allocs -46%; http time -13%, B/op -38%,
allocs -45%.

## What changed

- **HTML parser.** Reads only the attributes it uses (`href`, `id`, `class`, `alt`) instead of building
  a map per tag. Text outside the title and link tails is never decoded, and tails use the raw token
  unless it holds `&`, CR or NUL. Tails are split without `strings.Fields`, and the four common
  time layouts are read by hand. A date-shaped word the fast reader rejects still goes to
  `time.ParseInLocation`, and a differential test pins the result to `time.Parse`.
- **`CleanHref`.** A plain `name` or `name/` href skips `strings.Split` and unescapes once.
- **JSON parser.** Uses `encoding/json/jsontext` values, so keys, types and numbers need no token
  boxing. Escaped names and invalid UTF-8 take the old decoding path.
- **Listing tables.** The HTML collector sizes its slice and dedup map from the record count, and
  `ReadDir` allocates all `fileInfo` values of a listing as one slice.
- **`httpx.Client`.** Shares the header map with the transport unless auth will write to it, re-arms
  one stall timer per body, builds range requests directly, and skips the origin key without auth.
- **`ParseHTTPDate`.** Reads canonical IMF-fixdate by hand and falls back to `net/http.ParseTime`.
- **Read-ahead.** The buffer is reused when it is large enough.

The security limits (byte, entry, name, token and nesting caps, duplicate and unsafe name
filtering) are unchanged, and the existing tests and 10-second fuzz runs of all four parsers pass.

## Ideas not taken

- **Digest hashing without `strings.Join`.** Writing parts straight into the hash with
  `io.WriteString` allocated more, because the digests have no `WriteString` and each call copies the
  string. Digest is about 1 µs per authenticated request, so a pool was not worth it.
- **Hand-written XML scanner or `RawToken`.** `encoding/xml` dominates `ParseXML`. `RawToken` skips
  the end-tag matching check, so the parser would need its own, and a custom scanner risks
  differences in entity and charset handling. XML listings are the rarest flavor.
- **Presizing JSON and XML collectors.** A fixed hint doubled the bytes of small listings. Only the
  HTML parser knows its entry count.
- **Challenge parsing.** Costs about 0.6 µs and runs only on a 401.
- **Pooling `fileInfo` or skipping the dedup map.** Entries must be unique and need not be sorted,
  so the map stays.
- **Skipping the per-request context and `Request` copy in `Client`.** The remaining allocations
  sit inside `net/http`'s transport.
