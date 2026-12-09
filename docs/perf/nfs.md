# NFS client performance

This page records the benchmarks for the NFS client stack, what the profiles
showed, the changes that were kept, and the ideas that were not taken.

## Benchmarks

| Package | Benchmarks |
|---|---|
| `internal/xdr` | scalar and opaque encode and decode (64 B, 4 KiB, 1 MiB) |
| `internal/sunrpc` | `Call` round trip over `net.Pipe` (32 B and 1 MiB payloads, serial and parallel), record read and write |
| `nfs/internal/nfs4` | READ (1 MiB), READDIR (100 entries with attributes), GETATTR and COMPOUND lookup-chain replies; `EncodeAttrs`, `DecodeAttrs`, `Request` |
| `nfs` | end to end against `nfstest` in memory over NFS 4.2: `Stat`, `StatParallel`, `ReadDir1500`, `ReadAt1MiB`, `ReadSequential5MiB` (through read-ahead), `OpenClose` |

The end-to-end numbers include the in-process test server, so allocations
there are the sum of both sides. The read benchmarks use a file without zero
bytes. An all-zero file is answered with a READ_PLUS hole, which never decodes
data.

### Method

Other builds and tests run on the machine outside the benchmark lock, so two
runs taken minutes apart can differ by 10 to 30 percent. Each comparison here
builds an old and a new test binary, then alternates six runs of each inside
one locked window (`GOMAXPROCS=2`, `-benchtime 200ms`) and feeds the two files
to `benchstat`. The packages whose code did not change (`xdr`, `nfs4`) serve
as a control: they show no significant change, but their time/op has a spread
of 15 to 25 percent. B/op and allocs/op are deterministic, so they are the
reliable part of the table. Time deltas under about 10 percent did not
reproduce between runs.

## Results

Original code against the final state, six alternating runs each.

| Benchmark | time/op | B/op | allocs/op |
|---|---|---|---|
| sunrpc `Call/32` | 4.28 µs → 3.54 µs (-17%, p=0.009) | 1441 → 845 (-41%) | 21 → 16 (-24%) |
| sunrpc `CallParallel` | 4.60 µs → 3.69 µs (-20%, p=0.002) | 1441 → 845 (-41%) | 21 → 16 (-24%) |
| sunrpc `Call/1MiB` | 422 µs → 348 µs (-17%, p=0.002) | 7.53 MiB → 6.53 MiB (-13%) | 30 → 31 (+3%) |
| nfs `Stat` | 86.3 µs → 83.3 µs (not significant) | 83.7 KiB → 67.6 KiB (-19%) | 292 → 282 (-3%) |
| nfs `StatParallel` | not significant | 85.6 KiB → 69.6 KiB (-19%) | 294 → 284 (-3%) |
| nfs `OpenClose` | 36.5 µs → 33.7 µs (-8%, p=0.009) | 76.6 KiB → 68.9 KiB (-10%) | 380 → 360 (-5%) |
| nfs `ReadAt1MiB` | 1025 µs → 990 µs (not significant) | 7.05 MiB → 5.05 MiB (-28%) | 111 → 105.5 (-5%) |
| nfs `ReadSequential5MiB` | 5.45 ms → 5.30 ms (not significant) | 40.6 MiB → 30.6 MiB (-25%) | 5177 → 5102 (-1%) |
| nfs `ReadDir1500` | not significant | 7.936 MiB → 7.919 MiB (-0.2%) | 81.31k → 81.26k |

All B/op and allocs/op differences above have p=0.002. The end-to-end read
benchmarks did not show a reproducible time gain; two earlier runs that did
(-7% and -4%) did not repeat in the final run.

## What the profiles showed

CPU time in the end-to-end benchmarks is almost entirely goroutine wake-ups
over `net.Pipe` (`pthread_cond_signal`, `usleep`). The client code itself is a
few percent of the samples, so the changes target allocation volume. The mutex profile of `StatParallel` shows 0.3 ms of contention over a
whole second, so the slot table is not a bottleneck. `StatParallel` is no
faster than serial `Stat` because the in-process server runs calls under one
lock.

## What changed

1. **Large READ payloads share the reply record** (`xdr`, `sunrpc`, `v4`).
   Each reply record is allocated for that reply alone. The decoder gained
   `AliasOpaque(minLen)`, which returns a capacity-clipped slice of the input
   for opaques of at least `minLen` bytes, and `sunrpc` turns it on from
   4 KiB. Smaller values (file handles, names, owners) are still copied so
   they never pin a record of up to 1 MiB. `expandReadPlus` returns a lone data
   segment as it is. A 1 MiB read went from three copies of the data to one.
2. **Request encoders are reused and records go out in one write**
   (`sunrpc`). Encoders come from a `sync.Pool`. The buffer starts with four
   reserved bytes for the record header, so a request is one `Write` instead
   of a `net.Buffers` of two.
3. **Compound operations are scanned in place and lookup chains are
   presized** (`nfs4`, `v4`). An `NfsArgop4` is about 500 bytes.
   `session.cacheable` cloned all operations to look at their codes;
   `Compound.HasOp` does not. `lookupChunk` grew its slice by doubling;
   `Compound.Grow` reserves it.

Each change is its own commit with the benchstat output in the body.

## Ideas not taken

- **Pooling the reply channel of each call.** It saves one allocation, but a
  channel created inside a `testing/synctest` bubble cannot be used from
  another bubble, and the pooled channel crashed the session tests. Dropped.
- **Pooling result decoders** (`xdr.Decoder.Reset`). One allocation and 80 bytes
  per call, no measurable time. Not worth a `Reset` method and a pool.
- **Pre-sizing `Compound.ops` to four on first use.** Measured at 1.8 percent
  of B/op, within the noise on time. `Grow` at the one place that knows the
  length did better.
- **Aliasing small opaques in READDIR replies.** Names and attribute values
  are copied once per entry, about two allocations of roughly 25 per entry.
  The client needs a way to ask for aliasing per operation, and a handle kept
  from a reply would pin the whole 64 KiB record. The gain is under 10 percent
  of allocations on a path limited by the server and scheduling.
- **Dropping the `slices.Clone` of the attribute mask in `DecodeAttrs`.** One
  small allocation per attribute set, lost in `ReadDir1500`'s 81k.
- **Avoiding the `WithSequence` copy** (77 MB over a 1 s `Stat` run, 7 percent of
  bytes). The copy of a 500-byte struct per operation is needed because the
  compound is reused for a retry on another slot. A slot reserved at the front
  of every compound would remove it but changes `Len` and `Ops` for every
  caller.
- **Making the generated unions smaller.** `NfsArgop4` and `NfsResop4` carry a
  pointer per operation (504 and 568 bytes). A compact union form would cut the
  bytes of every compound, but it is a change to `internal/xdrgen` and every
  generated type, beyond what a performance pass should take.
- **`strings.Builder`, `fmt` removal, bit-op padding, bounds-check hints.** The
  profiles show none of these. `pad` and the `Encoder` already run at zero
  allocations and a few nanoseconds per value.
- **An interface conversion per field in the decoder.** There is none: the
  generated code calls methods on the concrete `*xdr.Decoder`.

## Risks

- `AliasOpaque` relies on the caller owning the buffer exclusively. `sunrpc`
  does, because `readRecord` allocates a new record per reply and hands it to
  one call. A future change that reuses record buffers must turn it off. A large
  opaque value in a result keeps its reply record alive for as long as the
  value is held, up to `MaxRecordSize`.
- The request encoder pool assumes `net.Conn.Write` does not keep the buffer
  after it returns, as the `net.Conn` contract requires.
