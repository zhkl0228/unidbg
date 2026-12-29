#include "kvm.h"
#include "optional.h"

/*
 * What vectors.S calls at EL1 for an instruction that is undefined on this CPU, with the control page.
 */

EL1 static void finish(uint64_t *control) {
  if(control[CONTROL_MDSCR] & DBG_MDSCR_SS) { // the step exception of the next instruction comes first
    control[CONTROL_SPSR] &= ~(uint64_t) DBG_SPSR_SS;
  }
}

/*
 * 1 when it ran, 0 for the host to run it, 2 when it may be one of kvm_run_vector.
 */
EL1 int kvm_run_undefined(uint64_t *control) {
  uint32_t insn = *(const uint32_t *) control[CONTROL_ELR];
  if((insn & 0xbf000000) == 0x0e000000 || insn >> 24 == 0x5e) {
    return 2;
  }
  if(!optional_run_general(insn, control + CONTROL_SNAPSHOT, &control[CONTROL_ELR], control[CONTROL_MDSCR] & DBG_MDSCR_MDE)) {
    return 0;
  }
  finish(control);
  return 1;
}

EL1 int kvm_run_vector(uint64_t *control) {
  uint32_t insn = *(const uint32_t *) control[CONTROL_ELR];
  if(!optional_crypto(insn, (t_vector *) (control + CONTROL_VECTORS), (const t_aes_boxes *) (control + CONTROL_AES_BOXES))) {
    return 0;
  }
  control[CONTROL_ELR] += 4;
  finish(control);
  return 1;
}
