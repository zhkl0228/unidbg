/*
 * The guest's handler of synchronous exceptions from EL0 while the step ring is installed, copied into the vector
 * page and entered from its lower EL synchronous slot. It records into the ring what the hooks need and goes back to
 * EL0 without a VM exit; the Java side replays the records after the next exit, before handling it.
 *
 * A software step with ELR_EL1 in [begin, end), other than skip, on a page the page map has open and not at an
 * exclusive access: records the registers the instruction about to run sees (a step record), sets SPSR_EL1.SS to
 * step it too. A closed page has no execute permission until the Java side opens it: recording the step there would
 * record it twice, as the instruction abort its fetch takes comes back with the step exception before it again.
 *
 * A watchpoint while watching is on, at a load or store of general registers, not exclusive, ordered nor atomic:
 * records the registers before it (a watch record), turns the watchpoints off with MDSCR_EL1.MDE and steps the
 * instruction. The step exception after it records the registers after it (a post record), which hold what a load
 * read, and turns them back on; when the code hook is not stepping, stepping goes off with them.
 *
 * Every other exception, and what the ring cannot take (outside the window, closed page, exclusive, atomic, SIMD and
 * FP, ring full), leaves through hvc #1 with x0-x3 as they were, which is what the vector did before.
 *
 * SP_EL1 holds the control block (see STEP_RING_* in hypervisor.mm):
 *   0x00 x0, x1 and 0x10 x2, x3 saved while the handler runs
 *   0x20 begin, 0x28 end, 0x30 skip: the window
 *   0x38 cur: where the next record goes; 0x40 limit: the last address a record may start at
 *   0x48 the page number (address >> 14) of the page map's first byte; 0x50 nonzero to check the page map
 *   0x58 nonzero to take watchpoints; 0x60 nonzero while the code hook steps; 0x68 nonzero between a watch record
 *        and its post record
 *   0x100 the page map: a byte per 16K page from that one, nonzero when open
 * A record is 36 words: x0-x30, sp_el0, pc, spsr_el1, the kind (0 step, 1 watch, 2 post), far_el1 of a watch.
 */

/*
 * Appends a record at x1 and moves cur past it; uses x2 and x3, with x0-x3 as they were saved.
 */
.macro RECORD kind, far
    ldp x2, x3, [sp, #0x00]
    stp x2, x3, [x1, #0x00]
    ldp x2, x3, [sp, #0x10]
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
    str x1, [sp, #0x38]
.endm

    .text
    .p2align 2
    .globl _step_ring_handler
    .globl _step_ring_handler_end
_step_ring_handler:
    stp x0, x1, [sp, #0x00]
    stp x2, x3, [sp, #0x10]
    mrs x0, esr_el1
    ubfx x0, x0, #26, #6
    cmp x0, #0x32                   // software step from a lower EL
    b.eq 10f
    cmp x0, #0x34                   // watchpoint from a lower EL
    b.eq 20f
    b 9f

10:
    ldr x1, [sp, #0x68]
    cbz x1, 11f
    str xzr, [sp, #0x68]            // the step after the instruction a watchpoint stopped
    ldr x1, [sp, #0x38]
    RECORD 2, 0
    mrs x1, mdscr_el1
    orr x1, x1, #0x8000             // MDE: the watchpoints back
    ldr x2, [sp, #0x60]
    cbnz x2, 12f
    and x1, x1, #0xfffffffffffffffe // SS off: the code hook does not step
    msr mdscr_el1, x1
    b 8f
12:
    msr mdscr_el1, x1
11:
    mrs x0, elr_el1
    ldp x1, x2, [sp, #0x20]
    cmp x0, x1
    b.lo 9f
    cmp x0, x2
    b.hs 9f
    ldr x1, [sp, #0x30]
    cmp x0, x1
    b.eq 9f
    ldr x1, [sp, #0x50]
    cbz x1, 3f
    ldr x1, [sp, #0x48]
    lsr x2, x0, #14
    sub x2, x2, x1
    add x2, x2, #0x100
    ldrb w2, [sp, x2]
    cbz w2, 9f                      // a closed page
3:
    ldr w1, [x0]                    // the instruction about to run
    and w2, w1, #0x3f800000
    mov w3, #0x08000000
    cmp w2, w3
    b.ne 1f
    tbz w1, #21, 9f                 // load / store exclusive
    tbnz w1, #31, 9f
    b 2f                            // CASP
1:
    and w2, w1, #0xfffff0ff
    mov w3, #0x305f
    movk w3, #0xd503, lsl #16
    cmp w2, w3
    b.eq 9f                         // CLREX
2:
    ldp x1, x2, [sp, #0x38]
    cmp x1, x2
    b.hi 9f                         // ring full
    RECORD 0, 0
    mrs x3, spsr_el1
    orr x3, x3, #0x200000           // SPSR_EL1.SS: step the next instruction too
    msr spsr_el1, x3
8:
    ldp x0, x1, [sp, #0x00]
    ldp x2, x3, [sp, #0x10]
    eret

20:
    ldr x1, [sp, #0x58]
    cbz x1, 9f
    mrs x0, elr_el1
    ldr w1, [x0]                    // the instruction the watchpoint stopped, not run yet
    tbz w1, #27, 9f                 // not a load or store: op0 is x1x0
    tbnz w1, #25, 9f
    tbnz w1, #26, 9f                // SIMD and FP: the values are in Q registers
    and w2, w1, #0x3f000000
    mov w3, #0x08000000
    cmp w2, w3
    b.eq 9f                         // exclusive and ordered
    mov w3, #0x0c00
    movk w3, #0x3b20, lsl #16
    and w2, w1, w3
    mov w3, #0x38200000
    cmp w2, w3
    b.eq 9f                         // atomic: it stores what it makes of the memory, which no register may keep
    ldp x1, x2, [sp, #0x38]
    add x3, x1, #0x120
    cmp x3, x2
    b.hi 9f                         // no room for it and its post record
    RECORD 1, 1
    mov x1, #1
    str x1, [sp, #0x68]
    mrs x1, mdscr_el1
    and x1, x1, #0xffffffffffff7fff // MDE off: the instruction runs unwatched
    orr x1, x1, #1                  // SS: the step exception after it turns them back on
    msr mdscr_el1, x1
    mrs x3, spsr_el1
    orr x3, x3, #0x200000
    msr spsr_el1, x3
    b 8b

9:
    ldp x0, x1, [sp, #0x00]
    ldp x2, x3, [sp, #0x10]
    hvc #1
    eret
_step_ring_handler_end:
