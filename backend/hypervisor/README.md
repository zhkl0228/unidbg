# Apple Silicon Hypervisor backend

ARM64 emulator backend using the macOS Hypervisor.framework. Allows you to emulate Android and iOS ARM64 native libraries on Apple Silicon at near-native speed.

The guest's own page tables map memory by pages of 4 KB, each with the permissions unidbg gives it, though Hypervisor.framework gives a guest memory by the 16 KB pages of the Mac only. So Android code maps, protects and unmaps single pages of 4 KB as on a device, and a write to read-only memory, a jump into memory that is not executable or an access to unmapped memory stops the run as it does with unicorn2.

## Supported Platforms

| Platform | Architecture | Output |
|----------|-------------|--------|
| macOS | ARM64 (Apple Silicon) | `osx_arm64/libhypervisor.dylib` |

## Prerequisites

- Apple Silicon Mac (M1/M2/M3/M4)
- Xcode Command Line Tools
- JDK (`JAVA_HOME` environment variable must be set)

## Sign the Java Binary

The Hypervisor.framework requires a special entitlement. Sign the `java` binary before running:

```bash
cd backend/hypervisor/assets
sudo ./ldid -M -Shypervisor.entitlements "$JAVA_HOME"/bin/java
```

## Test

The tests of the project run 64-bit code on this backend too with `-Dtest.hypervisor=true`, in a `java` signed as above:

```bash
mvn -pl unidbg-android -am -Dmaven.test.skip=false -DfailIfNoTests=false -Dtest=FilesTest -Dtest.hypervisor=true test
```

## Build

```bash
cd backend/hypervisor/src/main/native/hypervisor
./build.sh
```

Build artifacts are placed in `src/main/resources/natives/osx_arm64/`.

The dylib is built with `-mmacosx-version-min=11.0`; the macOS-specific code paths below are selected at runtime with `@available`, so one binary covers every supported release.

## macOS 27

macOS 27 changed the private layout of Hypervisor.framework (`Hv::Vcpu` and the vCPU context buffer). Builds older than commit `a1cfee9e` do not work on it.

### Symptoms with an older build

- `java.lang.IllegalStateException: Illegal JNI version: 0xffffffff` from `callJNI_OnLoad`
- Warnings such as `Read memory failed: address=0x..., size=0` followed by `HypervisorException: ret=1` in almost every library initializer
- With debug logging on `HypervisorBackend64`: `syndrome=0x92000035 ... ec=0x24`, `dfsc=0x35`

In older builds the guest ran without page tables and relied on `HCR_EL2.DC=1` to make memory Normal. They wrote that bit through a fixed offset inside `Hv::Vcpu`, which on macOS 27 lands in a different field, so memory stays Device and every `LDXR`/`STXR` faults (DFSC `0x35`, unsupported exclusive access). Now the page tables say that memory is Normal. Update to a build that contains the fix, or rebuild the dylib.

### How the backend works on macOS 27+

No fixed offsets into framework-private structures are used:

| | macOS 27+ | macOS 15.0 – 26 | Before macOS 15 |
|---|---|---|---|
| `context_save` / `context_restore` | public register API | raw copy of the vCPU context buffer (0x1000 bytes) | raw copy (0x7C0 bytes) |
| `_vcpus` symbol lookup | not used | required, aborts with `Verify _vcpus failed` on mismatch | required |

On macOS 27+ a saved context holds only per-thread state: X0–X30, PC, CPSR, FPCR, FPSR, ELR_EL1, SPSR_EL1, Q0–Q31, plus SP_EL0, CPACR_EL1, TPIDR_EL0 and TPIDRRO_EL0. vCPU-wide state is left alone: HCR_EL2 and the other control fields, VBAR/SCTLR, MDSCR (single step), timers, and the hardware breakpoint/watchpoint registers. As a result, restoring a context no longer drops hardware breakpoints or watchpoints installed after it was saved. The raw copy keeps them too on macOS 15.0 – 26. Before macOS 15 it rolls them back.
