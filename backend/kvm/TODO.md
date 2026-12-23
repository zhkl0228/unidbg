# KVM backend: TODO

What the backend still lacks against unicorn2, in the order to do it. Test on a real Cortex-A72 (Raspberry Pi 4) against
unicorn2 on the same board: there, on kernel 5.4, the guest's EL1 receives the software step and watchpoint exceptions
below from AArch64, A32 and Thumb EL0.

## Phase 2: read and write hooks in 64-bit code

`hook_add_new(ReadHook)` and `hook_add_new(WriteHook)` throw `UnsupportedOperationException`, so `traceRead` and
`traceWrite` do too. Do them as the hypervisor backend does (`HypervisorBackend64`, `hypervisor.mm`, `stepring.S`,
`memaccess.h`):

- Each range takes a hardware watchpoint (`DBGWVR<n>_EL1` / `DBGWCR<n>_EL1`, set with `KVM_SET_ONE_REG`; the A72 has
  4), with the address mask for one aligned block of up to 2 GB; past them, or for a range no block covers, throw.
- A watchpoint hit is EC 0x34 at the guest's EL1. The vector code records the registers, as the step ring does
  (`vectors.S`: the record's last word is kept for it), then steps the access with the watchpoints off and turns them
  back on at the step exception.
- The access is decoded from the instruction, as `memaccess.h` does, ported to C for `kvm.c`: which registers move,
  how many bytes each and from which address. A read is reported after the load ran, with the value loaded; a write
  before the store, with the value stored. A form not decoded throws with the instruction word.
- While every read / write hook only looks (`traceRead` and `traceWrite` without a listener, `ReplayableReadHook`,
  `ReplayableWriteHook`), the guest records the accesses of general registers in the ring and leaves only when it is
  full; the hooks are called afterwards, a ring at a time, as the code hooks are. Any other hook, and SIMD and FP and
  exclusive accesses, take an exit per access.
- Faults stay as unicorn2 has them: an access to unmapped memory or one EL0 may not make reports the same address,
  size and pc.

## Phase 3: code and memory hooks in 32-bit code

In 32-bit code, adding a code hook throws `UnsupportedOperationException` (`KvmBackend32.stepInstruction`), and a
breakpoint goes away at its first hit.

- The software step works from A32 and Thumb EL0 (EC 0x32): the step handler records r0-r15 and the cpsr; `reg_read`
  answers from the record during a replay, as on the 64-bit side.
- Breakpoints stay: lift the `BKPT`, step its instruction, write it back, as `KvmBackend64` does with `BRK`.
- IT blocks, as unicorn2 has them: the hooks do not see an instruction its IT block skips. A `BKPT` runs even where its
  IT block skips it, so a breakpoint on a skipped instruction must not hit: lift it without a callback and step the
  instruction, which the CPU then skips. The exception's SPSR holds the IT state of the `BKPT` itself, so the lifted
  instruction steps under the right condition; a `BKPT` of the guest's own goes on with that state advanced.
- A pc written in a callback in an IT block leaves the block, as unicorn2 and dynarmic do.
- Read and write hooks: watchpoints from A32 and Thumb EL0 (EC 0x34) as in phase 2, with a decoder of the A32 and
  Thumb loads and stores, LDM, STM, LDRD, STRD and VLDM, VSTM included.
