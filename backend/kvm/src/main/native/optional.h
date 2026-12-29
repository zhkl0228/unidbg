#ifndef OPTIONAL_H
#define OPTIONAL_H

#include <stdbool.h>
#include <stdint.h>

/*
 * What the instructions that ARMv8.0 leaves to the CPU do, for a host whose CPU lacks them. Each function returns false for an
 * instruction that is not one of its own.
 */

typedef union {
  uint8_t b[16];
  uint16_t h[8];
  uint32_t s[4];
  uint64_t d[2];
} t_vector;

// Copied to the guest with the vectors, see optional.c
#define EL1 __attribute__((section("kvm_el1")))

// TCR_EL1.T0SZ
#define OPTIONAL_ADDRESS_BITS 36

typedef struct {
  uint8_t encrypt[256];
  uint8_t decrypt[256];
} t_aes_boxes;

void optional_create_boxes(t_aes_boxes *boxes);

/*
 * AESE to AESIMC, SHA1*, SHA256* and PMULL of 64 bits: v holds the 32 registers.
 */
bool optional_crypto(uint32_t insn, t_vector *v, const t_aes_boxes *boxes);

/*
 * An instruction that accesses memory: LDADD to SWP, CAS, CASP, LDAPR, LDAPUR, STLUR, LDRAA and LDRAB.
 */
typedef struct {
  int rn;           // the base, 31 for sp
  int64_t offset;
  int size;         // of the whole access in bytes
  bool read;
  bool write;
  bool writeback;   // of the address to the base
} t_optional_access;

bool optional_access(uint32_t insn, t_optional_access *access);

/*
 * Does what optional_access has decoded, at the memory of the access, but for the writeback. x holds x0-x30.
 */
void optional_load_store(uint32_t insn, uint64_t *x, void *memory);

/*
 * At EL1 only: runs an instruction that needs no vector register, one of optional_access or of pointer authentication, and moves
 * the pc. x holds x0-x30 and SP. False with nothing done for any other, and for an access that the host has to see: one that
 * faults, and any while there are watchpoints.
 */
bool optional_run_general(uint32_t insn, uint64_t *x, uint64_t *pc, bool watching);

/*
 * The registers of an instruction on numbers. x[31] is 0 and stays so, nzcv has the flags in bits 28 to 31.
 */
typedef struct {
  t_vector v[32];
  uint64_t x[32];
  uint32_t nzcv;
  uint32_t fpcr;
  uint32_t fpsr;
} t_optional_state;

/*
 * The vector registers that an instruction of optional_crypto or optional_float may read, a bit for each: Rd, Rn, Rm and Ra.
 */
uint32_t optional_vectors(uint32_t insn);

/*
 * The arithmetic of half precision, SQRDMLAH and SQRDMLSH, FCMLA, FCADD and FJCVTZS, in optional_float.c. It writes to Rd only.
 */
bool optional_float(uint32_t insn, t_optional_state *state);

#endif
