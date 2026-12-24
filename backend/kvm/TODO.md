# KVM backend: TODO

What the backend still lacks against unicorn2, in the order to do it. Test on a real Cortex-A72 (Raspberry Pi 4) against
unicorn2 on the same board: there, on kernel 5.4, the guest's EL1 receives the software step and watchpoint exceptions
below from AArch64, A32 and Thumb EL0.

## Phase 3: read and write hooks in 32-bit code

Code hooks, the single step and breakpoints run in A32 and Thumb code as in 64-bit code, by the software step; adding a
read or write hook throws `UnsupportedOperationException`.

- Read and write hooks: watchpoints from A32 and Thumb EL0 (EC 0x34), which the guest sends to the host, as on the 64-bit
  side, with a decoder of the A32 and Thumb loads and stores as unicorn2 reports them: LDM, STM, LDRD, STRD, VLDR, VSTR,
  VLDM, VSTM, the literal loads, TBB and TBH, and VLD1-VLD4 and VST1-VST4 of multiple structures, one lane and all lanes.
  unicorn2 has no LDA, STL, LDAEX or STLEX in 32-bit code.
- A store that a watchpoint and an alignment fault both stop: the unaligned LDRD, STRD, LDM and STM run in the backend,
  which must report their accesses too.
- A `BKPT` of the guest's own in an IT block goes on with the IT state of the `BKPT`, not advanced past it.

## Hooks and breakpoints: what still differs

- At a breakpoint the code hooks see its instruction before the breakpoint's callback; unicorn2 calls them in the order
  they were added, dynarmic calls the callback first. The counts agree.

## Read and write hooks in 64-bit code: what still differs

- The decoder, `A64LoadStore`, knows the forms seen in traces. A load or store of another form that a watchpoint stops
  throws `UnsupportedOperationException` with its instruction word: LDPSW, LDNP and STNP, LDTR and STTR, the atomic
  memory operations (LDADD, SWP, CAS and the rest), the literal loads, the SIMD loads and stores of single structures and
  LD2-LD4 and ST2-ST4. unicorn2 reports them; hypervisor warns and reports nothing.
- A load or store that runs into memory EL0 may not use faults with nothing done, where unicorn2 has written the bytes
  before the fault, or loaded them into a SIMD register. The hooks hear of the same accesses.
- Without a code hook, a store-exclusive to an address watched for writes but not for reads cannot see the
  load-exclusive or CLREX before it: it succeeds as if the load-exclusive had just run, where after a CLREX, or with no
  load-exclusive, unicorn2's fails. hypervisor does the same.
