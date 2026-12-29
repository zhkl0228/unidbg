# [unicorn2](https://github.com/unicorn-engine/unicorn) backend

The default ARM emulator backend, based on [Unicorn Engine 2](https://github.com/unicorn-engine/unicorn) (upstream `2.1.4` with unidbg's changes: the branch [`unidbg-2.1.4`](https://github.com/zhkl0228/unicorn/commits/unidbg-2.1.4) of the fork). Supports emulating ARM32/ARM64 native libraries on macOS, Linux and Windows.

## Supported Platforms

| Platform | Architecture | Output |
|----------|-------------|--------|
| macOS | ARM64 | `osx_arm64/libunicorn.dylib` |
| macOS | x86_64 | `osx_64/libunicorn.dylib` |
| Linux | x86_64 | `linux_64/libunicorn.so` |
| Linux | ARM64 | `linux_arm64/libunicorn.so` |
| Windows | x86_64 | `windows_64/unicorn.dll` |

## Prerequisites

### macOS Native Build

- Xcode Command Line Tools
- JDK (`JAVA_HOME` environment variable must be set)
- `pkg-config` (`brew install pkgconf`), required by unicorn's `qemu/configure`
- The unicorn source is the branch `unidbg-2.1.4` of [the fork](https://github.com/zhkl0228/unicorn):
  upstream `2.1.4` and unidbg's changes to it, a commit each. `build.sh` clones it into
  `~/git/unicorn-2.1.4` if missing and builds the commit `UNICORN_COMMIT` in `build.sh` names: it
  refuses a tree at another commit or with changes not committed. A change to unicorn is a commit of
  the branch, which `UNICORN_COMMIT` then names.

#### The Apple Silicon JIT change

The first commit of the branch, *Fix Apple Silicon JIT protection for hooks running in a foreign
runtime*, only changes behaviour on Apple Silicon. Unicorn 2.1.x caches the per-thread `MAP_JIT`
write protection, skips `pthread_jit_write_protect_np()` when the cache already matches, and restores
the caller's state only when the outermost API call returns, but HotSpot toggles the same state on
every JNI transition. A `uc_*` call made from a Java hook (e.g. `munmap` in a syscall handler, or a
nested `emu_start`) then patches translated code with the thread still in execute mode and dies with
`SIGBUS` in `do_tb_phys_invalidate`; and once that is avoided, the nested call returns to Java in
write mode and the JVM faults on its own code. The commit always applies the requested state, and
every API call, a nested one as well, hands the thread back in the state it was called in. Its first
version ([unicorn#2417](https://github.com/unicorn-engine/unicorn/pull/2417)) handed the thread back
in the state of the outermost call, which broke a nested call made from a hook unicorn calls while it
translates code. Drop it once upstream unicorn ships an equivalent fix.

### Docker Cross-Compilation (Linux / Windows)

- [Docker](https://www.docker.com/) (with `docker buildx` multi-platform support)

Docker downloads the source of `UNICORN_COMMIT` from the fork on GitHub and compiles it inside the container.

## Build

All builds are performed via a single `build.sh` script located in this directory:

```bash
cd unidbg-api/src/main/native/unicorn2

# Build all platforms
./build.sh all

# Build macOS only (ARM64 + x86_64)
./build.sh osx

# Build a single macOS target
./build.sh osx_arm64
./build.sh osx_64

# Build all Docker targets (Linux + Windows)
./build.sh docker

# Build a single Docker target
./build.sh linux_64
./build.sh linux_arm64
./build.sh windows_64

# Clean build (rebuild from scratch)
./build.sh --clean osx
```

Set the `UNICORN_HOME` environment variable to specify a custom unicorn source path (defaults to `~/git/unicorn-2.1.4`):

```bash
UNICORN_HOME=/path/to/unicorn ./build.sh osx_arm64
```

Build artifacts are placed in `unidbg-api/src/main/resources/natives/<platform>/`.

## Scalar memory access

The JNI binding provides optional scalar-memory APIs for little-endian 1, 2,
4, and 8 byte values. They use the same Unicorn memory access checks as
`mem_read` and `mem_write`, without allocating a Java byte array for each value.
`Unicorn.hasScalarMemoryAccess()` reports native scalar-read support (API v1),
and `Unicorn.hasScalarMemoryWriteAccess()` reports scalar-write support (API v2).

Every bundled library includes both optimizations. Older native libraries
remain compatible: the Java binding detects the optional API version and falls
back to byte-array access for unsupported operations. No instruction tracing
or memory validation is turned off by these optimizations. System-write tracing
and custom `onSystemWrite` observers continue receiving byte-array callbacks;
only the unobserved default path avoids the notification allocation.

## Bounded bulk JNI transfers

Bulk reads and writes of 1 through 4096 bytes use a per-call native stack
buffer with JNI array-region transfers instead of an acquired array-elements
buffer. Larger transfers retain the existing path. This avoids holding a pinned
Java array across Unicorn operations and keeps the same guest-memory checks,
callbacks and cache behavior. Every bundled library includes this path.

The native bulk-read entry point rejects lengths outside `0..Integer.MAX_VALUE`
before allocating a Java array, preventing truncation of the destination size.

## Read-only host/API writes

The engine commit *Skip the topology rebuild for host writes to read-only RAM* avoids rebuilding the guest memory topology for host
writes to already-readonly, ordinary root RAM mappings. It keeps full-range
validation, FlatView/RAMBlock clipping, and pre/post TLB and jump-cache flushes.
It does not grant guest write permission or automatically invalidate translated
blocks. Writable memory, MMIO, snapshot/COW mappings, and initially inconsistent
pointer-backed readonly state retain the legacy path.

This is a workload-specific optimization, not a general speed multiplier.
Read-only-write microbenchmarks benefit strongly as mapped-region counts grow;
complete application timings remain mixed, and individual writable-memory
microbenchmarks can be slightly slower. It was runtime-validated on Linux x86_64
alone.

## Bounded private RAM backing reuse

The engine commit *Reuse bounded private RAM backings* reuses up to 128 internally owned host RAM allocations
per emulator. Total admission is capped at 1 MiB, charging each payload plus one
host page for allocator/guard overhead. Non-host-page-sized allocations retain a
separate 64 KiB admission limit; individual payloads cannot exceed 64 KiB. Fixed
cache metadata is additional. These limits are not a universal bound on
platform-specific virtual-address reservation overhead.

The occupied entries form a dense prefix. Removal swaps the final entry into
the vacated slot, so a burst of same-sized pages can reuse its first matching
entry without scanning empty slots. Only exact-size buffers are reused, with
their original alignment restored and all payload bytes cleared before reuse.
Caller-owned `mem_map_ptr` buffers are never admitted. Every retained allocation
is released during emulator close, including when memory snapshots have held
unmapped regions until late teardown.

This does not keep freed guest mappings alive or cache RAMBlock/MemoryRegion
objects. Normal map/unmap validation, permissions, TB/TLB invalidation, partial
unmaps and snapshot/COW ownership remain in place. Public host reads/writes and
guest accesses to an unmapped guest address still fail.

Linux x86_64 paired fresh-process checks of this larger page pool versus the
previous eight-entry implementation found a 100-entry Map-to-JNI signing workload
about 24% faster in its operation phase and 23% faster end to end. A small-map
workload improved about 4%; peak RSS was essentially unchanged for both. Long
security-library encryption/decryption checks were near neutral to slightly
faster, with peak RSS changes around 1%. Fifteen paired cold-start repetitions
per workload were near neutral. Early sparse-cache experiments with slower
security-library samples were rejected rather than shipped.

This is not an overall 20x claim. ARM32/ARM64 dense ownership/accounting, zeroing,
mixed-size reuse, permissions, unmapped accesses, executable remapping,
caller-owned buffers, partial unmaps, memory snapshots and close/leak checks
passed, along with the Java regression checks. Other platform binaries have not
been runtime-validated here.

## Stable guest-store mapping reuse

The engine commit *Reuse the stable mapping of a guest store* avoids a second MemoryRegion lookup within the same
ordinary guest store. It reuses the first result only while the access remains
stable: snapshots and registered write hooks disable reuse, and unmapped,
protected, copy-on-write and watchpoint paths invalidate that decision before
performing callbacks or recovery. MMIO and discarded writes retain their existing
paths. Atomic/probe callers still perform the original lookup.

This is a per-access local value, not a persistent mapping cache. No SDK names,
input values or expected outputs select the optimization. Guest permissions,
NOTDIRTY decisions, translated-code invalidation, hooks and snapshot semantics
are unchanged; no new heap allocation or retained-memory pool is introduced.

Seven alternating fresh-JVM pairs per workload on Linux x86_64 found the
security-library and Telegram workloads approximately 9-15% faster in the
operation phase, using the geometric mean of paired speed ratios. Small-map
and JNA workloads were near neutral. Paired peak-RSS geometric means changed by
less than approximately 1% in either direction. These measurements are not a
universal speed multiplier or an overall 20x claim.
Fifteen paired new-JVM starts per workload were near neutral end to end;
individual short startup/load subphases remained noisy. OS caches were not cleared.

ARM32/ARM64 upstream unit tests and Java regressions passed, with additional
private differential checks for scalar/unaligned/cross-page writes, permissions,
snapshot/COW, self-modifying guest code, MMIO and callback behavior. Remapping the
currently written page inside its own write callback remains an observed baseline
failure; this change neither enables the fast path there nor repairs that case.
Only the Linux x86_64 binary was runtime-validated here.

## Terminal page-dispatch compaction

The engine commit *Skip the full scan of terminal page-dispatch nodes* tracks the remaining radix depth during dispatch-tree
compaction, including already-compressed edges. A terminal node contains only
leaf section entries; unassigned holes are leaf entries too. Its full scan
cannot recurse or find a single child to collapse, so that scan is skipped.
Nonterminal compaction and every mapping/invalidation operation remain unchanged.
This is a general tree invariant, not an SDK, input or expected-result shortcut.
No persistent field, mapping cache or heap allocation is added.

Seven alternating fresh-JVM pairs per workload on Linux x86_64 found the two
Map-to-JNI signing workloads approximately 1.13x and 1.15x faster in their
operation phase, with every pair improving. This corresponds to approximately
12% and 13% less operation time, not an overall application speed multiplier.
Other workloads did not show a reliable benefit. An initial approximately 2.6%
Telegram64 throughput decrease was not reproduced in ten additional pairs.
Keeping all original and additional measurements, TT and Telegram64 were near
neutral, while JNA64 remained approximately 2.4% lower in throughput. Its wide
exploratory interval includes both neutrality and a small regression; this is
not proof that all workloads are unaffected. Follow-up workloads were selected
after inspecting the first results, and no original measurements were discarded.

Paired peak-RSS geometric means were approximately unchanged, within about 1%
after combining those follow-ups; TT peak RSS remained noisy and does not
establish a tight memory bound. Java allocation totals were essentially
unchanged. Fifteen paired fresh-JVM starts per workload did not establish a
broad cold-start benefit. OS caches were not cleared. These are incremental,
workload-dependent results, not the requested overall 20x improvement.

Private validation included byte-identical old/new trees across randomized and
boundary mappings, repeated compaction, address/undefined-behavior sanitizers,
ARM32/ARM64 upstream unit tests, guest-store and callback checks, mapping
ownership/permissions, 200 memory-snapshot restore/close cycles, and Java
regressions. Leak detection was unavailable in the sanitizer environment; no
leak-freedom claim is made. The known baseline remap-inside-write-callback
failure remains outside this optimization. Only the Linux x86_64 binary was
runtime-validated.

## Validated first-store section reuse

The engine commit *Reuse a validated section index for the first store* records an existing dispatch-section index alongside a
TLB entry, only for ordinary RAM sections covering the complete physical page
in the same address-space dispatch. A guest store can use that index instead of
its first mapping query only while the original write TLB tag is valid and
matching, with no snapshot or registered write hook. The index has no independent
lifetime: normal invalidation, refill and whole-entry victim swaps remain in
force. Invalid or ineligible entries retain the original query. Callback and
recovery paths, permissions, NOTDIRTY/SMC, MMIO and COW behavior are unchanged.
This is a general mapping invariant, with no SDK names or expected-result cache.

The field uses existing alignment padding in the tested Linux x86_64 builds:
`CPUIOTLBEntry` remains 16 bytes for both ARM32 and ARM64 guests. No additional
heap allocation or retained MemoryRegion object is introduced. The optimization
is disabled on 32-bit hosts; other host platforms have not been runtime-tested.

Relative to commit `d0b9577`, seven alternating fresh-JVM pairs for each of eight
workloads found security-library and Telegram operation phases approximately
7-10% faster and TT approximately 3% faster. Small-map signing was near neutral;
large-map signing and JNA had negative throughput point estimates of about 0.7%
and 0.8%. Their exploratory intervals include neutrality and small regressions,
so this is not a claim that every workload is unaffected. All original pairs
were retained; the earlier short screening runs are not included in these figures.

Paired peak-RSS geometric means ranged from about -2.5% to +1.3%. The two
security-library workloads increased about 0.7% and 0.9%; TT was noisy, with its
exploratory ratio interval spanning roughly -8% to +7%. Unchanged entry size does
not imply zero process-memory cost or a strict peak-memory bound. Fifteen paired
fresh-JVM starts per workload did not establish a broad cold-start improvement;
OS caches were not cleared. Intervals are exploratory, single-workload bootstrap
intervals without multiple-comparison correction, on one host configuration.
These are incremental results, not an overall 20x speedup.

ARM32/ARM64 upstream units, Java regressions and private differential checks
passed. Additional checks covered nonidentity virtual mappings above 4 GiB,
aliases, read-driven victim swaps followed by stores, section renumbering after
topology changes, permissions/hooks, explicit TLB flushes, split mappings and
memory snapshots. The complete upstream-plus-changes source sequence was also
reproduced. IOMMU/subpage paths are conservatively excluded when the eligibility
conditions do not hold, but were not separately runtime-tested. The previously
noted write-callback remapping failure remains unchanged. Only the bundled
Linux x86_64 library was runtime-validated for this change.

## Validated warm ARM exit handling

The commit *Avoid recompiling warm ARM exit blocks* avoids repeatedly generating eligible empty ARM32/ARM64 exit blocks.
It reuses the existing WFI helper only when code translations are already valid
and special execution modes/hooks are absent; otherwise it retains translation.
No persistent cache, SDK check or expected-result substitution is added.

Corrected identical-runtime-path comparisons against `67df098` found repeated
TT calls approximately 17.3% faster with approximately 72.3% lower peak RSS;
measured Java allocation was unchanged. Seven other workloads did not establish
a speedup or a significant sustained regression, which is not proof of
nonregression. Cold tests found no broad startup improvement and a small
exploratory Telegram ARM64 RSS increase. Earlier different-path JNA results were
confounded by the benchmark paths, as confirmed with identical-binary A/A tests.
See [measurement and validation details](../../../../../docs/performance/WARM_EXIT_RESULTS.md)
for intervals, limitations, preserved adverse observations and reproduction.
Only Linux x86_64 was tested. This is not an overall 20x speedup.

## Validated direct cached-RAM section lookup

The commit *Resolve a cached RAM section in the global dispatch* uses the current global physical dispatch for an already-validated
RAM section index at the existing guarded store call site. It removes redundant
attribute dispatch, without broadening eligibility, retaining raw pointers,
adding fields or skipping permission/MMU checks. Generic I/O lookup is unchanged.

Seven identical-path pairs per workload against `462a85d` found approximately
2–5% incremental operation/wall improvements in six of eight workloads; two were
inconclusive. TT peak RSS increased approximately 2.05 MiB / 1.7% consistently,
while other long-workload RSS intervals included neutrality. This is a small
memory tradeoff, not a zero-growth guarantee. Cold tests show no broad startup
gain. See [full validation and limits](../../../../../docs/performance/DIRECT_RAM_SECTION_RESULTS.md).
Only Linux x86_64 was runtime-tested; overall 20x is not achieved.

## Guarded AArch64 NOTDIRTY byte stores

The commit *Outline AArch64 NOTDIRTY byte stores* narrows a common AArch64 byte-store helper path while retaining the
complete dirty tracking and self-modifying-code invalidation call. Other flags,
hooks, snapshots, permissions and misses keep the original slow path. ARM32's
cputlb machine-code text is unchanged; no SDK check or persistent cache is added.

Seven independent same-path pairs per workload against `e737a30d` found Telegram
ARM64 work time about 10.2% lower and process wall about 9.7% lower; other long
workloads did not establish changes. This is an ARM64 optimization with a
concentrated measured benefit, not universal acceleration. Long peak RSS was
near-neutral; a separate cold confirmation observed TT RSS about +350 KiB / 0.4%.
Cold-start acceleration and strict nonregression are not established. See
[full results and adverse observations](../../../../../docs/performance/AARCH64_BYTE_STORE_RESULTS.md).
Only Linux x86_64 was runtime-tested. Overall 20x remains unachieved.


## Guarded ARM32 word and AArch64 doubleword stores

The commit *Add guarded ARM32 word and AArch64 doubleword stores* adds narrow little-endian 4-byte ARM32 and 8-byte AArch64 NOTDIRTY
store paths on 64-bit hosts, retaining alignment, mapping/permission guards and
complete dirty/SMC handling. Other cases retain the original fallback; no new
cache or per-engine field is added.

Seven same-path pairs per workload against `cae8988` found equal-case long work
about 5.3% lower and process wall about 4.8% lower, concentrated in security-library
and Telegram workloads. Aggregate peak RSS was near-neutral. Independent targeted
confirmation did not consistently reproduce initial map-memory/load regressions,
but observed JNA startup approximately 5 ms higher on average, and cold whole-process
intervals still allow small regressions. This is not a universal startup improvement or a
strict nonregression guarantee. See [full results and limits](../../../../../docs/performance/GUARDED_WIDE_STORE_RESULTS.md).
Only Linux x86_64 was runtime-tested. Overall 20x remains unachieved.

## Many regions, splits and exit checks

Three commits that programs with a large runtime of their own, such as ART, gain the most from. The engine
now uses pages of 4 KB (`uc_ctl_set_page_size`) instead of the 1 KB that QEMU has for old ARM CPUs.

- *Allow more regions than a page has bytes*: the TLB kept the number of a region in the low bits of an address, so
  with more than 1024 of them an access had the permissions and callbacks of another one. The searches for a place in
  the RAM list were quadratic: 4000 mappings took about a minute and take 0.4 s now.
- *Split a region without copying it*: `mem_protect` and `mem_unmap` of a part copied the whole region twice, which
  also made all of its pages resident, and built the view of the memory up to five times. The parts now keep the host
  memory they have, and the view is built once. The host memory of a split region is freed with the last of its
  parts; the pages of a part that goes away before are given back to the host.
- *Check for an exit only where one can be asked for*: each load and store called a helper that looks whether the run is
  to end. The slow path of the access does that now, which is where faults and callbacks come from, and the start of a
  block looks at the request without a call. With memory hooks the check is as before.

Measured on Linux arm64 (Apple M5 Max), best of two runs, against the library before the three commits:

| Workload | Before | After |
| --- | --- | --- |
| Sorting 16384 numbers, 40 times | 977 ms | 499 ms |
| Binary trees of 8192 nodes, 40 times | 81 ms | 45 ms |
| SHA-256 of 2.5 MB | 59 ms | 34 ms |
| ART: from the start of the VM to the end of `ArtAppTest`, 8 tests | fails, 9.6 s with the first commit alone | 4.3 s |
