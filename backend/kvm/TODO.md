# KVM backend: TODO

Where the backend still differs from unicorn2. Test on a real Cortex-A72 (Raspberry Pi 4) against unicorn2 on the same
board: there, on kernel 5.4, the guest's EL1 receives the software step and watchpoint exceptions from AArch64, A32 and
Thumb EL0.

`MemoryHookTest` compares what the read and write hooks see.

## Instructions that the host does not have

- The guest runs on the processor of the host, so code that takes an instruction for granted that this one lacks ends with
  `Undefined instruction`. The Cortex-A72 of the Raspberry Pi 4 has no crypto extension (AES, SHA), no LSE atomics and no
  `LDAPR`: Android libraries are made for that, but the libraries of iOS are not. `CommonCrypto` of iOS 7.1 fails there, and
  most of what a firmware from iOS 13 on does. The libraries for arm64e, those of iOS 17 and later, also take pointer
  authentication and half precision. unicorn2 and dynarmic run them on the same board.
- The vectors get these instructions as an exception, so the backend could do what they do, one exception each.

## Nested runs

- Java that native code called cannot call native code again, as it can on unicorn2, dynarmic and hypervisor: a JNI patch,
  a hook, a breakpoint callback, a block of `ObjC.newBlock`, or `dlopen` of a library with functions that a resolver picks
  (`STT_GNU_IFUNC`). `isReentrant()` is false, and `AbstractEmulator.emulate` throws `UnsupportedOperationException`.
- hypervisor got it with `suspendRun` in `8d680a7f`: the callbacks run after the vCPU has left the guest, so the inner run
  takes the same vCPU, and the outer one gets back its registers and what it was in the middle of. Here that is more, as
  the vectors keep state in the control page of the guest, of which there is one: the snapshot of the registers of the last
  trap, `CONTROL_ELR` and `CONTROL_SPSR`, an instruction being stepped over with its watchpoints
  (`CONTROL_STEP_OVER`), and the entries of the step ring that were not replayed yet. A `KVM_EXIT_MMIO` is only complete
  after the next `KVM_RUN` (`mmio_pending`), which has to come before the registers are saved.
- Then `JniNestedCallTest` with KVM among its backends, the part of `PreemptionTest` that asks for `isReentrant()`, and
  `NSBlockTest` without its exception for KVM. 32-bit code needs the Raspberry Pi.

## Hooks: what still differs

- A read or write hook that writes the pc and stops the run: the run stops with the pc at the load or store, which did
  not run, and forgets the pc written. unicorn2 runs the instruction and stops at the pc written.

## Read and write hooks in 32-bit code: what still differs

- The guest leaves the exclusive and the VFP and ASIMD loads and stores to the host: each one a watchpoint stops takes
  a VM exit, a `ReplayableReadHook` or `ReplayableWriteHook` too.
- The decoder, `A32LoadStore`, knows the forms seen in traces and checked against unicorn2. A load or store of another
  form that a watchpoint stops throws `UnsupportedOperationException` with its instruction word.
- unicorn2 has no LDA, STL, LDAEX or STLEX in 32-bit code. The backend runs them, and reports LDA and STL as one access,
  LDAEX and STLEX as LDREX and STREX.
- A load or store of several elements that runs into memory EL0 may not use faults with nothing done, where unicorn2 has
  loaded or stored the elements before the fault: LDM, STM, VLDM, VSTM, VLD1-VLD4 and VST1-VST4. The hooks hear of the
  same accesses.
- The same store-exclusive limit as in 64-bit code, below.

## Read and write hooks in 64-bit code: what still differs

- The decoder, `A64LoadStore`, knows the forms checked against unicorn2. A load or store of another form that a
  watchpoint stops throws `UnsupportedOperationException` with its instruction word: the memory tags, the memory copies,
  the 64-byte loads and stores and the 128-bit atomics.
- The guest leaves the atomic memory operations to the host, as it does the exclusive, SIMD and FP loads and stores:
  each one a watchpoint stops takes a VM exit, a `ReplayableReadHook` or `ReplayableWriteHook` too.
- An atomic memory operation or an exclusive not aligned faults, with `SIGBUS` for a guest that handles it, where the core
  cannot do it: one with FEAT_LSE2 only across a 16-byte boundary. unicorn2 raises a data abort for any not aligned.
- A load or store that runs into memory EL0 may not use faults with nothing done, where unicorn2 has written the bytes
  before the fault, or loaded them into a SIMD register. The hooks hear of the same accesses.
- Without a code hook, a store-exclusive to an address watched for writes but not for reads cannot see the
  load-exclusive or CLREX before it: it succeeds as if the load-exclusive had just run, where after a CLREX, or with no
  load-exclusive, unicorn2's fails. hypervisor does the same.
