/*
 * EL1's code, which install_vectors copies to the page VBAR_EL1 holds: the vector table, the stub that invalidates the
 * TLB, and the handler of the software steps of AArch64 EL0.
 *
 * An exception leaves through the trap: its registers and the offset of its entry saved, a store to the page below
 * SP_EL1, which no memory region maps, makes a KVM_EXIT_MMIO. The native code reads what was saved, and the store
 * returns to restore what it changed, x0 and x1 as the host has them by then, and to return to EL0.
 *
 * A software step, of the code hooks or the debugger, leaves too, unless it can go on without the host:
 *   - in the window, a record of the registers the instruction about to run sees goes into the step ring, for the hooks
 *     to be called with after the next exit;
 *   - outside it, the step goes on as long as the steps outside the window left last, for the code to come back without
 *     an exit, from a call out of it most of the time.
 * It leaves when the host wants every step, at a page not mapped, whose fetch faults, at an exclusive load or store or
 * at a CLREX, whose monitor the native code keeps as the step exceptions clear it, with the ring full, or when the steps
 * outside the window are used up, for the host to stop stepping.
 *
 * SP_EL1 holds the control page, see CONTROL_* in kvm.h:
 *   0x00 x0, x1 and 0x40 x2, x3, saved while this code runs
 *   0x10 ESR_EL1, 0x18 FAR_EL1, 0x20 ELR_EL1, 0x28 SPSR_EL1 and 0x30 the offset of the entry, for the trap
 *   0x38 nonzero for the TLB to be invalidated after the trap
 *   0x50 begin and 0x58 end of the window, end excluded
 *   0x60 where the next record goes, 0x68 the last address a record may start at, 0 for no ring
 *   0x70 the steps outside the window left, 0x78 what a step in the window sets them to
 *   0x80 nonzero for every step to leave
 * A record is 36 words: x0-x30, sp_el0, pc, spsr_el1, the kind (0 for a step) and a word for the watchpoints to come.
 */

    .text
    .p2align 12
    .globl kvm_vectors
    .globl kvm_vectors_end
    .hidden kvm_vectors
    .hidden kvm_vectors_end

.macro ENTRY offset
    .org kvm_vectors + \offset
    stp x0, x1, [sp]
    mov x0, #\offset
    b trap
.endm

kvm_vectors:
    ENTRY 0x000
    ENTRY 0x080
    ENTRY 0x100
    ENTRY 0x180
    ENTRY 0x200
    ENTRY 0x280
    ENTRY 0x300
    ENTRY 0x380
    .org kvm_vectors + 0x400        // synchronous, lower EL using AArch64
    stp x0, x1, [sp]
    b step
    ENTRY 0x480
    ENTRY 0x500
    ENTRY 0x580
    ENTRY 0x600
    ENTRY 0x680
    ENTRY 0x700
    ENTRY 0x780

    .org kvm_vectors + 0x800        // TLBI_STUB_ADDRESS
    tlbi vmalle1is
    dsb ish
    isb
    eret

/*
 * x0 holds the offset of the entry, x0 and x1 as they were saved.
 */
trap:
    str x0, [sp, #0x30]
    mrs x0, esr_el1
    mrs x1, far_el1
    stp x0, x1, [sp, #0x10]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x0, x1, [sp, #0x20]
    ldp x0, x1, [sp]
    sturb w0, [sp, #-0x10]          // the trap
    msr tpidr_el1, x0               // x0 as the host left it
    ldr x0, [sp, #0x38]
    cbz x0, 1f
    str xzr, [sp, #0x38]
    tlbi vmalle1is
    dsb ish
    isb
1:
    mrs x0, tpidr_el1
    eret

/*
 * Appends a record at x1 and moves where the next one goes past it; uses x2 and x3, with x0-x3 as they were saved.
 */
.macro RECORD
    ldp x2, x3, [sp, #0x00]
    stp x2, x3, [x1, #0x00]
    ldp x2, x3, [sp, #0x40]
    stp x2, x3, [x1, #0x10]
    stp x4, x5, [x1, #0x20]
    stp x6, x7, [x1, #0x30]
    stp x8, x9, [x1, #0x40]
    stp x10, x11, [x1, #0x50]
    stp x12, x13, [x1, #0x60]
    stp x14, x15, [x1, #0x70]
    stp x16, x17, [x1, #0x80]
    stp x18, x19, [x1, #0x90]
    stp x20, x21, [x1, #0xa0]
    stp x22, x23, [x1, #0xb0]
    stp x24, x25, [x1, #0xc0]
    stp x26, x27, [x1, #0xd0]
    stp x28, x29, [x1, #0xe0]
    mrs x2, sp_el0
    stp x30, x2, [x1, #0xf0]
    mrs x2, elr_el1
    mrs x3, spsr_el1
    stp x2, x3, [x1, #0x100]
    stp xzr, xzr, [x1, #0x110]
    add x1, x1, #0x120
    str x1, [sp, #0x60]
.endm

step:
    mrs x0, esr_el1
    lsr x0, x0, #26
    cmp x0, #0x32                   // a software step from a lower EL
    b.ne 9f
    stp x2, x3, [sp, #0x40]
    ldr x0, [sp, #0x80]
    cbnz x0, 8f                     // the host wants every step
    mrs x0, elr_el1
    at s1e1r, x0
    isb
    mrs x1, par_el1
    tbnz x1, #0, 8f                 // not mapped: the fetch faults
    ldr w1, [x0]                    // the instruction about to run
    and w2, w1, #0x3f800000
    mov w3, #0x08000000
    cmp w2, w3
    b.eq 8f                         // an exclusive load or store
    and w2, w1, #0xfffff0ff
    mov w3, #0x305f
    movk w3, #0xd503, lsl #16
    cmp w2, w3
    b.eq 8f                         // CLREX
    ldp x1, x2, [sp, #0x50]
    cmp x0, x1
    b.lo 2f
    cmp x0, x2
    b.hs 2f
    ldp x1, x2, [sp, #0x60]
    cmp x1, x2
    b.hi 8f                         // no ring, or full
    RECORD
    ldr x1, [sp, #0x78]
    str x1, [sp, #0x70]
    b 3f
2:
    ldr x1, [sp, #0x70]
    cbz x1, 8f                      // outside the window for long: the host stops stepping
    sub x1, x1, #1
    str x1, [sp, #0x70]
3:
    mrs x1, spsr_el1
    orr x1, x1, #0x200000           // SPSR_EL1.SS: the instruction runs, then the next step exception
    msr spsr_el1, x1
    ldp x0, x1, [sp]
    ldp x2, x3, [sp, #0x40]
    eret
8:
    ldp x2, x3, [sp, #0x40]
9:
    mov x0, #0x400
    b trap

    .org kvm_vectors + 0x1000       // the page of the vector table, which the assembler refuses to go past
kvm_vectors_end:
