# KVM backend: TODO

Where the backend still differs from unicorn2. Test on a real Cortex-A72 (Raspberry Pi 4) against unicorn2 on the same
board: there, on kernel 5.4, the guest's EL1 receives the software step and watchpoint exceptions from AArch64, A32 and
Thumb EL0.

## Hooks and breakpoints: what still differs

- At a breakpoint the code hooks see its instruction before the breakpoint's callback; unicorn2 calls them in the order
  they were added, dynarmic calls the callback first. The counts agree.
- A `BKPT` of the guest's own in an IT block goes on with the IT state of the `BKPT`, not advanced past it.

## Read and write hooks in 32-bit code: what still differs

- The guest records no access of A32 or Thumb code: each one a watchpoint stops takes a VM exit, a
  `ReplayableReadHook` or `ReplayableWriteHook` too.
- The decoder, `A32LoadStore`, knows the forms seen in traces and checked against unicorn2. A load or store of another
  form that a watchpoint stops throws `UnsupportedOperationException` with its instruction word.
- unicorn2 has no LDA, STL, LDAEX or STLEX in 32-bit code. The backend runs them, and reports LDA and STL as one access,
  LDAEX and STLEX as LDREX and STREX.
- A load or store of several elements that runs into memory EL0 may not use faults with nothing done, where unicorn2 has
  loaded or stored the elements before the fault: LDM, STM, VLDM, VSTM, VLD1-VLD4 and VST1-VST4. The hooks hear of the
  same accesses.
- The same store-exclusive limit as in 64-bit code, below.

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
