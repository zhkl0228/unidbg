/*
 * EL1's code, which install_vectors copies to the pages from the one VBAR_EL1 holds on: the vector table, the stub that does
 * what Java asked of EL1, the handler of the software steps and watchpoints of EL0, AArch64, A32 and Thumb, and that of the
 * instructions the CPU does not have, with the code of optional.c after it.
 *
 * An exception leaves through the trap: its registers and the offset of its entry saved, with the registers of EL0, a
 * store to the page below SP_EL1, which no memory region maps, makes a KVM_EXIT_MMIO. The native code reads what was
 * saved, the registers of EL0 from memory instead of an ioctl each, and writes them back as it sets them, and the store
 * returns to do what the control page asks, to restore what it changed, x0 and x1 as the host has them by then, and to
 * return to EL0. From emu_start, the stub does what the control page asks, see sync_el1 in kvm.c.
 *
 * The watchpoints are loaded here, not with KVM_SET_ONE_REG, which Linux 5.4 sends to the first of them whichever is
 * named, as it does EL1's accesses it traps. Its MDSCR_EL1 written first, which KVM traps until EL1 owns the debug
 * registers, EL1 then reaches them: from there on KVM saves and restores each one.
 *
 * A software step, of the code hooks or the debugger, leaves too, unless it can go on without the host:
 *   - in the window, a record of the registers the instruction about to run sees goes into the step ring, for the hooks
 *     to be called with after the next exit;
 *   - outside it, the step goes on as long as the steps outside the window left last, for the code to come back without
 *     an exit, from a call out of it most of the time.
 * It leaves when the host wants every step, at a page not mapped, whose fetch faults, at an exclusive load or store or
 * at a CLREX, whose monitor the host keeps as the step exceptions clear it, at a 32-bit Thumb instruction across two
 * pages, with the ring full, or when the steps outside the window are used up, for the host to stop stepping.
 *
 * A watchpoint stops an instruction before its accesses. While every read / write hook only looks, the watch ring is
 * on: at a load or store of general registers, AArch64, A32 or Thumb, neither exclusive nor atomic, a watch record of
 * the registers before it goes into the ring, and the instruction steps over the watchpoints, MDSCR_EL1.MDE off and the
 * software step on. The step exception after it records the registers after it in a post record, which hold what a load
 * read, and restores MDSCR_EL1; it leaves for an emu_interrupt that found the instruction stepping over. A watchpoint
 * the ring does not take leaves, for the host to report the accesses and have the instruction step over the watchpoints
 * the same way, with no record after it. An instruction stepping over that leaves before its step exception, by an
 * exception of its own, has the native code restore MDSCR_EL1.
 *
 * An undefined instruction of AArch64 goes to optional.c, which runs those that ARMv8.0 leaves to the CPU. It has the
 * registers in the control page, and SP_EL0 for a stack, so an exception of its own still finds the control page in SP_EL1. An
 * instruction that it does not know leaves, for the host to run it or to report it, and so does an access that faults or that
 * the watchpoints may be for. A software step goes on as after any other instruction.
 *
 * An emu_interrupt that comes while EL1 runs has CONTROL_INTERRUPT set: EL1 leaves on its way back to EL0, with the syndrome of
 * a step. From kvm_leaving on it has looked already, and the host finishes the way back, see can_leave_guest.
 *
 * SP_EL1 holds the control page, see CONTROL_* in kvm.h:
 *   0x00 x0, x1 and 0x40 x2, x3, saved while this code runs
 *   0x10 ESR_EL1, 0x18 FAR_EL1, 0x20 ELR_EL1, 0x28 SPSR_EL1 and 0x30 the offset of the entry, for the trap
 *   0x38 nonzero for the TLB to be invalidated after the trap
 *   0x50 begin and 0x58 end of the window, end excluded
 *   0x60 where the next record goes, 0x68 the last address a record may start at, 0 for no ring
 *   0x70 the steps outside the window left, 0x78 what a step in the window sets them to
 *   0x80 nonzero for every step to leave: the low half as KvmBackend has it, the high half, 0x84, for an emu_interrupt
 *   0x88 the last address a watch record may start at, with room for its post record after it, 0 for no watch ring
 *   0x90 nonzero while an instruction steps over the watchpoints: 1 recorded, 2 reported by the host
 *   0x98 the MDSCR_EL1 to restore after it
 *   0xa0 nonzero for the watchpoints to be loaded: how many, DBGWVR<n>_EL1 at 0x300 + n * 16, DBGWCR<n>_EL1 after it
 *   0xa8 for the host, the value 0x90 had at the trap
 *   0xb0 nonzero while 0x100 holds the registers of EL0 the trap saved, which the host keeps as it sets them
 *   0xb8 the MDSCR_EL1 the host has set
 *   0xc0 what became of the undefined instruction, 0 when it is left to the host
 *   0x100 x0-x30 and 0x1f8 sp_el0 of EL0, with 0x20 and 0x28 its pc and pstate
 *   0x300 the watchpoints, 0x400 v0-v31 for optional.c, 0x600 its tables, and its stack down from 0x1000
 * A record is 36 words: x0-x30, sp_el0, pc, spsr_el1, the kind (0 for a step, 1 watch, 2 post) and far_el1 of a watch.
 * From AArch32, x0-x14 hold r0-r14.
 */

    .section kvm_el1, "ax", %progbits
    .p2align 12
    .globl kvm_vectors
    .hidden kvm_vectors
    .globl kvm_leaving
    .globl kvm_left
    .hidden kvm_leaving
    .hidden kvm_left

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
    b lower
    ENTRY 0x480
    ENTRY 0x500
    ENTRY 0x580
    .org kvm_vectors + 0x600        // synchronous, lower EL using AArch32
    stp x0, x1, [sp]
    b lower
    ENTRY 0x680
    ENTRY 0x700
    ENTRY 0x780

    .org kvm_vectors + 0x800        // SYNC_STUB_ADDRESS
    stp x0, x1, [sp]
    b sync

/*
 * The registers of EL0 but x0 and x1, which are saved at 0x00.
 */
.macro SAVE_REGISTERS
    stp x2, x3, [sp, #0x110]
    stp x4, x5, [sp, #0x120]
    stp x6, x7, [sp, #0x130]
    stp x8, x9, [sp, #0x140]
    stp x10, x11, [sp, #0x150]
    stp x12, x13, [sp, #0x160]
    stp x14, x15, [sp, #0x170]
    stp x16, x17, [sp, #0x180]
    stp x18, x19, [sp, #0x190]
    stp x20, x21, [sp, #0x1a0]
    stp x22, x23, [sp, #0x1b0]
    stp x24, x25, [sp, #0x1c0]
    stp x26, x27, [sp, #0x1d0]
    stp x28, x29, [sp, #0x1e0]
    mrs x0, sp_el0
    stp x30, x0, [sp, #0x1f0]
.endm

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
    SAVE_REGISTERS
    mov x0, #1
    str x0, [sp, #0xb0]
    ldp x0, x1, [sp]
    stp x0, x1, [sp, #0x100]
    sturb w0, [sp, #-0x10]          // the trap
    stp x0, x1, [sp]                // as the host left them
sync:
    ldr x0, [sp, #0x38]
    cbz x0, 1f
    str xzr, [sp, #0x38]
    tlbi vmalle1is
    dsb ish
    isb
1:
    ldr x0, [sp, #0xa0]
    cbz x0, 3f
    str xzr, [sp, #0xa0]
    mrs x1, mdscr_el1
    msr mdscr_el1, x1               // for EL1 to own the debug registers
.irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    ldr x1, [sp, #0x300 + \n * 16]
    msr dbgwvr\n\()_el1, x1
    ldr x1, [sp, #0x308 + \n * 16]
    msr dbgwcr\n\()_el1, x1
    cmp x0, #\n + 1
    b.eq 2f
.endr
2:
    isb
3:

/*
 * Back to EL0, with all of its registers but x0 and x1.
 */
leave:
    ldr w0, [sp, #0x84]
    cbnz w0, 1f                     // an emu_interrupt
kvm_leaving:
    ldp x0, x1, [sp]
    eret
kvm_left:
1:
    ldr x0, [sp, #0xb8]
    tbnz x0, #0, kvm_leaving        // the host steps: the next step exception leaves
    ldr x0, [sp, #0x90]
    cbnz x0, kvm_leaving            // so does the one after the instruction that steps over the watchpoints
    mov x0, #0xc8000000             // a software step from a lower EL
    msr esr_el1, x0
    b 9f

/*
 * Appends a record of the kind at x1 and moves where the next one goes past it; uses x2 and x3, with x0-x3 as they
 * were saved.
 */
.macro RECORD kind, far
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
    mov x2, #\kind
.if \far
    mrs x3, far_el1
.else
    mov x3, #0
.endif
    stp x2, x3, [x1, #0x110]
    add x1, x1, #0x120
    str x1, [sp, #0x60]
.endm

/*
 * Goes to the label when the A32 instruction in w1 is an exclusive load or store: LDREX, STREX, LDAEX, STLEX and their
 * sizes; uses w2 and w3.
 */
.macro ARM_EXCLUSIVE to
    mov w3, #0x02f0
    movk w3, #0x0f80, lsl #16
    and w2, w1, w3
    mov w3, #0x0290
    movk w3, #0x0180, lsl #16
    cmp w2, w3
    b.eq \to
.endm

/*
 * As ARM_EXCLUSIVE, for the 32-bit Thumb instruction whose halfwords are in w1 and w3; uses w0 and w2.
 */
.macro THUMB_EXCLUSIVE to
    and w2, w1, #0xffe0
    mov w0, #0xe840
    cmp w2, w0
    b.eq \to                        // LDREX, STREX
    mov w0, #0xe8c0
    cmp w2, w0
    b.ne 90f
    tbnz w3, #6, \to                // the other sizes, LDAEX and STLEX
90:
.endm

/*
 * A synchronous exception of EL0, x0 and x1 saved, which leaves from 9 by the entry it came in by.
 */
lower:
    mrs x0, esr_el1
    lsr x0, x0, #26
    cbz x0, undefined
    cmp x0, #0x34                   // a watchpoint from a lower EL
    b.eq watch
    cmp x0, #0x32                   // a software step from a lower EL
    b.ne 9f
    stp x2, x3, [sp, #0x40]
    ldr x0, [sp, #0x90]
    cbz x0, step
    str xzr, [sp, #0x90]            // after the instruction that stepped over the watchpoints
    cmp x0, #1
    b.ne 1f
    ldr x1, [sp, #0x60]
    RECORD 2, 0
1:
    ldr x1, [sp, #0x98]
    msr mdscr_el1, x1
    tbnz x1, #0, step               // the host steps: this step goes on as any other
    ldr w0, [sp, #0x84]
    cbnz w0, 8f                     // an emu_interrupt
    ldp x0, x1, [sp]
    ldp x2, x3, [sp, #0x40]
    eret
step:
    ldr x0, [sp, #0x80]
    cbnz x0, 8f                     // the host wants every step
    mrs x0, elr_el1
    at s1e1r, x0
    isb
    mrs x1, par_el1
    tbnz x1, #0, 8f                 // not mapped: the fetch faults
    mrs x2, spsr_el1
    tbnz x2, #4, 4f                 // AArch32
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
    b 5f
4:
    tbnz x2, #5, 6f                 // Thumb
    ldr w1, [x0]
    ARM_EXCLUSIVE 8f
    mov w3, #0xf01f
    movk w3, #0xf57f, lsl #16
    cmp w1, w3
    b.eq 8f                         // CLREX
    b 5f
6:
    ldrh w1, [x0]
    lsr w2, w1, #11
    cmp w2, #0x1d
    b.lo 5f                         // 16-bit
    and x2, x0, #0xfff
    cmp x2, #0xffe
    b.eq 8f                         // its second halfword on the next page
    ldrh w3, [x0, #2]
    THUMB_EXCLUSIVE 8f
    mov w0, #0xf3bf
    cmp w1, w0
    mov w0, #0x8f2f
    ccmp w3, w0, #0, eq
    b.eq 8f                         // CLREX
5:
    mrs x0, elr_el1
    ldp x1, x2, [sp, #0x50]
    cmp x0, x1
    b.lo 2f
    cmp x0, x2
    b.hs 2f
    ldp x1, x2, [sp, #0x60]
    cmp x1, x2
    b.hi 8f                         // no ring, or full
    RECORD 0, 0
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
    mrs x0, spsr_el1
    tst x0, #0x10
    mov x0, #0x400
    b.eq trap
    mov x0, #0x600                  // from AArch32
    b trap

/*
 * STP and LDP of the vector register n and the one after it, whose name the assembler does not make of an expression, at x1.
 */
.macro STORE_PAIR n
    .inst 0xad000000 | \n << 15 | (\n + 1) << 10 | 1 << 5 | \n
.endm
.macro LOAD_PAIR n
    .inst 0xad400000 | \n << 15 | (\n + 1) << 10 | 1 << 5 | \n
.endm

/*
 * An instruction that is undefined on this CPU, x0 and x1 saved.
 */
undefined:
    mrs x0, spsr_el1
    tbnz x0, #4, 9b                 // AArch32
    mrs x1, elr_el1
    stp x1, x0, [sp, #0x20]
    SAVE_REGISTERS
    ldp x0, x1, [sp]
    stp x0, x1, [sp, #0x100]
    mov x0, sp
    add x1, sp, #0x1000
    msr spsel, #0
    mov sp, x1
    bl kvm_run_undefined
    cmp x0, #2
    b.ne 1f
    msr spsel, #1                   // it needs the vector registers
    add x1, sp, #0x400
.irp n, 0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30
    STORE_PAIR \n
.endr
    mov x0, sp
    msr spsel, #0
    bl kvm_run_vector
    msr spsel, #1
    add x1, sp, #0x400
.irp n, 0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30
    LOAD_PAIR \n
.endr
1:
    msr spsel, #1
    str x0, [sp, #0xc0]
    ldp x0, x1, [sp, #0x20]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x0, x1, [sp, #0x100]
    stp x0, x1, [sp]
    ldp x2, x3, [sp, #0x110]
    ldp x4, x5, [sp, #0x120]
    ldp x6, x7, [sp, #0x130]
    ldp x8, x9, [sp, #0x140]
    ldp x10, x11, [sp, #0x150]
    ldp x12, x13, [sp, #0x160]
    ldp x14, x15, [sp, #0x170]
    ldp x16, x17, [sp, #0x180]
    ldp x18, x19, [sp, #0x190]
    ldp x20, x21, [sp, #0x1a0]
    ldp x22, x23, [sp, #0x1b0]
    ldp x24, x25, [sp, #0x1c0]
    ldp x26, x27, [sp, #0x1d0]
    ldp x28, x29, [sp, #0x1e0]
    ldp x30, x0, [sp, #0x1f0]
    msr sp_el0, x0
    ldr x0, [sp, #0xc0]
    cbnz x0, leave
    b 9b

watch:
    stp x2, x3, [sp, #0x40]
    ldr x2, [sp, #0x88]
    cbz x2, 8b                      // no watch ring
    mrs x2, spsr_el1
    mrs x0, elr_el1
    tbnz x2, #4, 2f                 // AArch32
    ldr w1, [x0]                    // the instruction the watchpoint stopped, not run yet
    tbz w1, #27, 8b                 // not a load or store: op0 is x1x0
    tbnz w1, #25, 8b
    tbnz w1, #26, 8b                // SIMD and FP: the values are in Q registers
    and w0, w1, #0x3f000000
    mov w3, #0x08000000
    cmp w0, w3
    b.ne 1f
    tbz w1, #23, 8b                 // exclusive
    tbnz w1, #21, 8b                // compare and swap
    b record                        // ordered
1:
    mov w3, #0x0c00
    movk w3, #0x3b20, lsl #16
    and w0, w1, w3
    mov w3, #0x38200000
    cmp w0, w3
    b.eq 8b                         // atomic: it stores what it makes of the memory, which no register may keep
    b record
2:
    tbnz x2, #5, 3f                 // Thumb
    ldr w1, [x0]
    lsr w2, w1, #28
    cmp w2, #0xf
    b.eq 8b                         // VLD1-VLD4 and VST1-VST4: the values are in D registers
    ubfx w2, w1, #26, #2
    cmp w2, #3
    b.eq 8b                         // VFP: so are they here
    ARM_EXCLUSIVE 8b
    b record
3:
    ldrh w1, [x0]
    lsr w2, w1, #11
    cmp w2, #0x1d
    b.lo record                     // 16-bit
    tbnz w1, #10, 8b                // VFP
    ldrh w3, [x0, #2]
    lsr w2, w1, #8
    cmp w2, #0xf9
    b.ne 4f
    tbz w1, #4, 8b                  // VLD1-VLD4 and VST1-VST4, among the loads of signed bytes and halfwords
4:
    THUMB_EXCLUSIVE 8b
record:
    ldr x1, [sp, #0x60]
    ldr x2, [sp, #0x88]
    cmp x1, x2
    b.hi 8b                         // no room for it and its post record
    RECORD 1, 1
    mov x1, #1
    str x1, [sp, #0x90]
    mrs x1, mdscr_el1
    str x1, [sp, #0x98]
    and x1, x1, #0xffffffffffff7fff // MDE off: the instruction runs unwatched
    orr x1, x1, #1                  // SS: the step exception after it turns them back on
    msr mdscr_el1, x1
    mrs x1, spsr_el1
    orr x1, x1, #0x200000
    msr spsr_el1, x1
    ldp x0, x1, [sp]
    ldp x2, x3, [sp, #0x40]
    eret

    .org kvm_vectors + 0x1000       // the page of the vector table, which the assembler refuses to go past
