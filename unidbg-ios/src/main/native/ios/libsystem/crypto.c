#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/param.h>
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonRandom.h>

// What CommonCrypto has since iOS 8, for GCM with those of iOS 7.1. No header of the SDK declares these functions

typedef uint32_t CCDigestAlgorithm;
typedef struct CCDigestCtx_t *CCDigestRef;

CCDigestRef CCDigestCreate(CCDigestAlgorithm algorithm);
int CCDigestUpdate(CCDigestRef digest, const void *data, size_t size);
int CCDigestFinal(CCDigestRef digest, uint8_t *output);
void CCDigestReset(CCDigestRef digest);
void CCDigestDestroy(CCDigestRef digest);
size_t CCDigestGetOutputSizeFromRef(CCDigestRef digest);

CCHmacContext *CCHmacCreate(CCDigestAlgorithm algorithm, const void *key, size_t key_size);
void CCHmacDestroy(CCHmacContext *context);
size_t CCHmacOutputSize(CCDigestAlgorithm algorithm);

CCCryptorStatus CCCryptorGCMAddIV(CCCryptorRef cryptor, const void *iv, size_t iv_size);
CCCryptorStatus CCCryptorGCMAddAAD(CCCryptorRef cryptor, const void *data, size_t size);
CCCryptorStatus CCCryptorGCMEncrypt(CCCryptorRef cryptor, const void *input, size_t size, void *output);
CCCryptorStatus CCCryptorGCMDecrypt(CCCryptorRef cryptor, const void *input, size_t size, void *output);
CCCryptorStatus CCCryptorGCMFinal(CCCryptorRef cryptor, void *tag, size_t *tag_size);

enum {
  MODE_GCM = 11,
  TAG_SIZE = 16,
  LEAST_TAG_SIZE = 8,
  LEAST_IV_SIZE = 12
};

CCCryptorStatus CCCryptorGCMSetIV(CCCryptorRef cryptor, const void *iv, size_t iv_size) {
  return iv && iv_size >= LEAST_IV_SIZE ? CCCryptorGCMAddIV(cryptor, iv, iv_size) : kCCParamError;
}

/** For a decryption the tag is what is expected. */
static CCCryptorStatus finish(CCCryptorRef cryptor, bool decrypts, void *tag, size_t tag_size) {
  uint8_t calculated[TAG_SIZE];
  size_t size = sizeof(calculated);
  CCCryptorStatus status = CCCryptorGCMFinal(cryptor, calculated, &size);
  if (status != kCCSuccess) {
    return status;
  }
  if (!decrypts) {
    memcpy(tag, calculated, tag_size);
    return kCCSuccess;
  }
  return timingsafe_bcmp(calculated, tag, tag_size) == 0 ? kCCSuccess : kCCUnspecifiedError;
}

// How iOS 7.1 lays out a cryptor. One in memory of the caller only has the address of that which is used
struct _CCCryptor {
  struct _CCCryptor *used;
  uint8_t others[0x40];
  CCOperation operation;
};

CCCryptorStatus CCCryptorGCMFinalize(CCCryptorRef cryptor, void *tag, size_t tag_size) {
  if (!cryptor || !tag || tag_size < LEAST_TAG_SIZE || tag_size > TAG_SIZE) {
    return kCCParamError;
  }
  struct _CCCryptor *used = cryptor->used ? cryptor->used : cryptor;
  return finish(cryptor, used->operation == kCCDecrypt, tag, tag_size);
}

static CCCryptorStatus run_gcm(CCOperation operation, CCAlgorithm algorithm, const void *key, size_t key_size, const void *iv, size_t iv_size,
                               const void *aad, size_t aad_size, const void *input, size_t size, void *output, void *tag, size_t tag_size) {
  if (algorithm != kCCAlgorithmAES) {
    return kCCParamError;
  }
  if (key_size != kCCKeySizeAES128 && key_size != kCCKeySizeAES192 && key_size != kCCKeySizeAES256) {
    return kCCKeySizeError;
  }
  if (!key || !tag || tag_size < LEAST_TAG_SIZE || tag_size > TAG_SIZE || (size && !output)) {
    return kCCParamError;
  }
  CCCryptorRef cryptor;
  CCCryptorStatus status = CCCryptorCreateWithMode(operation, MODE_GCM, algorithm, ccNoPadding, NULL, key, key_size, NULL, 0, 0, 0, &cryptor);
  if (status != kCCSuccess) {
    return status;
  }
  status = CCCryptorGCMSetIV(cryptor, iv, iv_size);
  if (status == kCCSuccess && aad_size) {
    status = CCCryptorGCMAddAAD(cryptor, aad, aad_size);
  }
  if (status == kCCSuccess && size) {
    status = (operation == kCCEncrypt ? CCCryptorGCMEncrypt : CCCryptorGCMDecrypt)(cryptor, input, size, output);
  }
  if (status == kCCSuccess) {
    status = finish(cryptor, operation == kCCDecrypt, tag, tag_size);
  }
  CCCryptorRelease(cryptor);
  if (status != kCCSuccess && operation == kCCDecrypt) {
    memset(output, 0, size);
  }
  return status;
}

CCCryptorStatus CCCryptorGCMOneshotEncrypt(CCAlgorithm algorithm, const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size,
                                           const void *input, size_t size, void *output, void *tag, size_t tag_size) {
  return run_gcm(kCCEncrypt, algorithm, key, key_size, iv, iv_size, aad, aad_size, input, size, output, tag, tag_size);
}

CCCryptorStatus CCCryptorGCMOneshotDecrypt(CCAlgorithm algorithm, const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size,
                                           const void *input, size_t size, void *output, const void *tag, size_t tag_size) {
  return run_gcm(kCCDecrypt, algorithm, key, key_size, iv, iv_size, aad, aad_size, input, size, output, (void *) tag, tag_size);
}

// ChaCha20 and Poly1305 of RFC 8439

static uint32_t load(const uint8_t *bytes) {
  uint32_t word;
  memcpy(&word, bytes, sizeof(word));
  return word;
}

static uint32_t rotate(uint32_t word, int bits) {
  return word << bits | word >> (32 - bits);
}

static void quarter_round(uint32_t *state, int a, int b, int c, int d) {
  state[a] += state[b];
  state[d] = rotate(state[d] ^ state[a], 16);
  state[c] += state[d];
  state[b] = rotate(state[b] ^ state[c], 12);
  state[a] += state[b];
  state[d] = rotate(state[d] ^ state[a], 8);
  state[c] += state[d];
  state[b] = rotate(state[b] ^ state[c], 7);
}

enum {
  CHACHA_KEY_SIZE = 32,
  CHACHA_NONCE_SIZE = 12,
  CHACHA_BLOCK_SIZE = 64
};

static void run_chacha(const uint8_t *key, const uint8_t *nonce, uint32_t counter, const uint8_t *input, size_t size, uint8_t *output) {
  uint32_t start[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
  for (int i = 0; i < 8; i++) {
    start[4 + i] = load(key + 4 * i);
  }
  start[12] = counter;
  for (int i = 0; i < 3; i++) {
    start[13 + i] = load(nonce + 4 * i);
  }
  for (size_t offset = 0; offset < size; offset += CHACHA_BLOCK_SIZE, start[12]++) {
    uint32_t state[16];
    memcpy(state, start, sizeof(state));
    for (int i = 0; i < 10; i++) {
      quarter_round(state, 0, 4, 8, 12);
      quarter_round(state, 1, 5, 9, 13);
      quarter_round(state, 2, 6, 10, 14);
      quarter_round(state, 3, 7, 11, 15);
      quarter_round(state, 0, 5, 10, 15);
      quarter_round(state, 1, 6, 11, 12);
      quarter_round(state, 2, 7, 8, 13);
      quarter_round(state, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) {
      state[i] += start[i];
    }
    for (size_t i = 0; i < CHACHA_BLOCK_SIZE && offset + i < size; i++) {
      output[offset + i] = input[offset + i] ^ ((const uint8_t *) state)[i];
    }
  }
}

static CCCryptorStatus check_sizes(size_t key_size, size_t nonce_size, size_t tag_size) {
  if (key_size != CHACHA_KEY_SIZE) {
    return kCCKeySizeError;
  }
  return nonce_size == CHACHA_NONCE_SIZE && tag_size == TAG_SIZE ? kCCSuccess : kCCParamError;
}

CCCryptorStatus CCCryptorChaCha20(const void *key, size_t key_size, const void *nonce, size_t nonce_size, uint32_t counter,
                                  const void *input, size_t size, void *output) {
  CCCryptorStatus status = check_sizes(key_size, nonce_size, TAG_SIZE);
  if (status == kCCSuccess) {
    run_chacha(key, nonce, counter, input, size, output);
  }
  return status;
}

struct poly1305 {
  uint64_t r0, r1;
  uint64_t h0, h1, h2; // the sum so far, below 2^130 but for a few bits
};

/** Adds the bytes with zeros up to a whole block, and multiplies modulo 2^130 - 5. */
static void add_padded(struct poly1305 *poly, const uint8_t *bytes, size_t size) {
  for (size_t offset = 0; offset < size; offset += 16) {
    uint64_t block[2] = {0, 0};
    memcpy(block, bytes + offset, MIN(size - offset, sizeof(block)));
    __uint128_t sum = (__uint128_t) poly->h0 + block[0];
    poly->h0 = (uint64_t) sum;
    sum = (__uint128_t) poly->h1 + block[1] + (uint64_t) (sum >> 64);
    poly->h1 = (uint64_t) sum;
    poly->h2 += (uint64_t) (sum >> 64) + 1;

    uint64_t s1 = poly->r1 + (poly->r1 >> 2); // 5 / 4 of r1, whose lowest two bits are 0
    __uint128_t d0 = (__uint128_t) poly->h0 * poly->r0 + (__uint128_t) poly->h1 * s1;
    __uint128_t d1 = (__uint128_t) poly->h0 * poly->r1 + (__uint128_t) poly->h1 * poly->r0 + poly->h2 * s1;
    uint64_t d2 = poly->h2 * poly->r0;
    d1 += (uint64_t) (d0 >> 64);
    d2 += (uint64_t) (d1 >> 64);
    uint64_t carry = (d2 & ~3ULL) + (d2 >> 2);
    sum = (__uint128_t) (uint64_t) d0 + carry;
    poly->h0 = (uint64_t) sum;
    sum = (__uint128_t) (uint64_t) d1 + (uint64_t) (sum >> 64);
    poly->h1 = (uint64_t) sum;
    poly->h2 = (d2 & 3) + (uint64_t) (sum >> 64);
  }
}

static void get_tag(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size, const uint8_t *encrypted, size_t size, uint8_t *tag) {
  uint8_t zeros[32] = {0};
  uint64_t poly_key[4];
  run_chacha(key, nonce, 0, zeros, sizeof(zeros), (uint8_t *) poly_key);
  struct poly1305 poly = {poly_key[0] & 0x0ffffffc0fffffff, poly_key[1] & 0x0ffffffc0ffffffc};
  uint64_t sizes[2] = {aad_size, size};
  add_padded(&poly, aad, aad_size);
  add_padded(&poly, encrypted, size);
  add_padded(&poly, (const uint8_t *) sizes, sizeof(sizes));

  __uint128_t reduced = (__uint128_t) poly.h0 + 5; // the sum minus 2^130 - 5, if that is not negative
  uint64_t g0 = (uint64_t) reduced;
  reduced = (__uint128_t) poly.h1 + (uint64_t) (reduced >> 64);
  if ((poly.h2 + (uint64_t) (reduced >> 64)) >> 2) {
    poly.h0 = g0;
    poly.h1 = (uint64_t) reduced;
  }
  __uint128_t result = ((__uint128_t) poly.h1 << 64 | poly.h0) + ((__uint128_t) poly_key[3] << 64 | poly_key[2]);
  memcpy(tag, &result, TAG_SIZE);
}

CCCryptorStatus CCCryptorChaCha20Poly1305OneshotEncrypt(const void *key, size_t key_size, const void *nonce, size_t nonce_size, const void *aad, size_t aad_size,
                                                        const void *input, size_t size, void *output, void *tag, size_t tag_size) {
  CCCryptorStatus status = check_sizes(key_size, nonce_size, tag_size);
  if (status == kCCSuccess) {
    run_chacha(key, nonce, 1, input, size, output);
    get_tag(key, nonce, aad, aad_size, output, size, tag);
  }
  return status;
}

CCCryptorStatus CCCryptorChaCha20Poly1305OneshotDecrypt(const void *key, size_t key_size, const void *nonce, size_t nonce_size, const void *aad, size_t aad_size,
                                                        const void *input, size_t size, void *output, const void *tag, size_t tag_size) {
  CCCryptorStatus status = check_sizes(key_size, nonce_size, tag_size);
  if (status != kCCSuccess) {
    return status;
  }
  uint8_t calculated[TAG_SIZE];
  get_tag(key, nonce, aad, aad_size, input, size, calculated);
  if (timingsafe_bcmp(calculated, tag, TAG_SIZE) != 0) {
    memset(output, 0, size);
    return kCCUnspecifiedError;
  }
  run_chacha(key, nonce, 1, input, size, output);
  return kCCSuccess;
}

// The derivation of keys

CCHmacContext *CCHmacClone(CCHmacContext *context) {
  CCHmacContext *clone = malloc(sizeof(*clone));
  return clone ? memcpy(clone, context, sizeof(*clone)) : NULL;
}

void CCHmacOneShot(CCDigestAlgorithm algorithm, const void *key, size_t key_size, const void *data, size_t size, void *mac) {
  CCHmacContext *context = CCHmacCreate(algorithm, key, key_size);
  if (context) {
    CCHmacUpdate(context, data, size);
    CCHmacFinal(context, mac);
    CCHmacDestroy(context);
  }
}

enum {
  MAX_DIGEST_SIZE = CC_SHA512_DIGEST_LENGTH,
  MAX_HKDF_BLOCKS = 255
};

/** Zero for a digest that there is not, where CommonCrypto has a negative error. */
static size_t get_digest_size(CCDigestAlgorithm algorithm) {
  size_t size = CCHmacOutputSize(algorithm);
  return size <= MAX_DIGEST_SIZE ? size : 0;
}

typedef uint32_t CCKDFAlgorithm;

enum {
  KDF_PBKDF2 = 0,
  KDF_COUNTER = 1,
  KDF_COUNTER_FIXED = 2,
  KDF_HKDF = 6,
  KDF_X963 = 7
};

struct part {
  const void *bytes;
  size_t size;
};

typedef struct {
  CCKDFAlgorithm algorithm;
  unsigned rounds;
  struct part salt; // or the label
  struct part context;
} *CCKDFParametersRef;

static CCStatus create_parameters(CCKDFParametersRef *created, CCKDFAlgorithm algorithm, unsigned rounds, struct part salt, struct part context) {
  if ((salt.size && !salt.bytes) || (context.size && !context.bytes)) {
    return kCCParamError;
  }
  CCKDFParametersRef parameters = malloc(sizeof(*parameters));
  if (!parameters) {
    return kCCMemoryFailure;
  }
  *parameters = (__typeof__(*parameters)) {algorithm, rounds, salt, context};
  *created = parameters;
  return kCCSuccess;
}

#define PART(name) ((struct part) {name, name##_size})
#define NO_PART ((struct part) {NULL, 0})

CCStatus CCKDFParametersCreatePbkdf2(CCKDFParametersRef *parameters, unsigned rounds, const void *salt, size_t salt_size) {
  return rounds ? create_parameters(parameters, KDF_PBKDF2, rounds, PART(salt), NO_PART) : kCCParamError;
}

CCStatus CCKDFParametersCreateCtrHmac(CCKDFParametersRef *parameters, const void *label, size_t label_size, const void *context, size_t context_size) {
  return create_parameters(parameters, KDF_COUNTER, 0, PART(label), PART(context));
}

CCStatus CCKDFParametersCreateCtrHmacFixed(CCKDFParametersRef *parameters, const void *context, size_t context_size) {
  return create_parameters(parameters, KDF_COUNTER_FIXED, 0, NO_PART, PART(context));
}

CCStatus CCKDFParametersCreateHkdf(CCKDFParametersRef *parameters, const void *salt, size_t salt_size, const void *context, size_t context_size) {
  return create_parameters(parameters, KDF_HKDF, 0, PART(salt), PART(context));
}

CCStatus CCKDFParametersCreateAnsiX963(CCKDFParametersRef *parameters, const void *context, size_t context_size) {
  return create_parameters(parameters, KDF_X963, 0, NO_PART, PART(context));
}

void CCKDFParametersDestroy(CCKDFParametersRef parameters) {
  memset_s(parameters, sizeof(*parameters), 0, sizeof(*parameters));
  free(parameters);
}

/** The key out of the MACs of the parts, each with a counter before it, or with the MAC before in front and the counter behind. */
static void derive_with_hmac(const CCHmacContext *start, size_t block_size, const struct part *parts, int count, bool feedback, uint8_t *output, size_t size) {
  uint8_t block[MAX_DIGEST_SIZE];
  uint32_t number = 1;
  for (size_t offset = 0; offset < size; offset += block_size, number++) {
    CCHmacContext context = *start;
    if (!feedback) {
      uint32_t counter = htonl(number);
      CCHmacUpdate(&context, &counter, sizeof(counter));
    } else if (offset) {
      CCHmacUpdate(&context, block, block_size);
    }
    for (int i = 0; i < count; i++) {
      CCHmacUpdate(&context, parts[i].bytes, parts[i].size);
    }
    if (feedback) {
      uint8_t counter = (uint8_t) number;
      CCHmacUpdate(&context, &counter, sizeof(counter));
    }
    CCHmacFinal(&context, block);
    memcpy(output + offset, block, MIN(block_size, size - offset));
  }
}

static void derive_with_rounds(const CCHmacContext *start, size_t block_size, const struct part *salt, unsigned rounds, uint8_t *output, size_t size) {
  uint32_t number = 1;
  for (size_t offset = 0; offset < size; offset += block_size, number++) {
    uint8_t block[MAX_DIGEST_SIZE], sum[MAX_DIGEST_SIZE] = {0};
    CCHmacContext context = *start;
    uint32_t counter = htonl(number);
    CCHmacUpdate(&context, salt->bytes, salt->size);
    CCHmacUpdate(&context, &counter, sizeof(counter));
    CCHmacFinal(&context, block);
    memcpy(sum, block, block_size);
    for (unsigned round = 1; round < rounds; round++) {
      context = *start;
      CCHmacUpdate(&context, block, block_size);
      CCHmacFinal(&context, block);
      for (size_t i = 0; i < block_size; i++) {
        sum[i] ^= block[i];
      }
    }
    memcpy(output + offset, sum, MIN(block_size, size - offset));
  }
}

static void derive_x963(CCDigestAlgorithm algorithm, const struct part *key, const struct part *context, uint8_t *output, size_t size) {
  CCDigestRef digest = CCDigestCreate(algorithm);
  size_t block_size = CCDigestGetOutputSizeFromRef(digest);
  uint32_t number = 1;
  for (size_t offset = 0; offset < size; offset += block_size, number++) {
    uint8_t block[MAX_DIGEST_SIZE];
    uint32_t counter = htonl(number);
    CCDigestReset(digest);
    CCDigestUpdate(digest, key->bytes, key->size);
    CCDigestUpdate(digest, &counter, sizeof(counter));
    CCDigestUpdate(digest, context->bytes, context->size);
    CCDigestFinal(digest, block);
    memcpy(output + offset, block, MIN(block_size, size - offset));
  }
  CCDigestDestroy(digest);
}

CCStatus CCHKDFExtract(CCKDFParametersRef parameters, CCDigestAlgorithm digest, const void *key, size_t key_size, void *output, size_t size) {
  size_t block_size = get_digest_size(digest);
  if (!block_size || !output || size != block_size || (key_size && !key) || parameters->algorithm != KDF_HKDF) {
    return kCCParamError;
  }
  CCHmacOneShot(digest, parameters->salt.bytes, parameters->salt.size, key, key_size, output);
  return kCCSuccess;
}

CCStatus CCHKDFExpand(CCKDFParametersRef parameters, CCDigestAlgorithm digest, const void *key, size_t key_size, void *output, size_t size) {
  size_t block_size = get_digest_size(digest);
  if (!block_size || !output || !size || !key || key_size != block_size || parameters->algorithm != KDF_HKDF) {
    return kCCParamError;
  }
  if (size > MAX_HKDF_BLOCKS * block_size) {
    return kCCUnspecifiedError;
  }
  CCHmacContext *context = CCHmacCreate(digest, key, key_size);
  derive_with_hmac(context, block_size, &parameters->context, 1, true, output, size);
  CCHmacDestroy(context);
  return kCCSuccess;
}

CCStatus CCDeriveKey(CCKDFParametersRef parameters, CCDigestAlgorithm digest, const void *key, size_t key_size, void *output, size_t size) {
  size_t block_size = get_digest_size(digest);
  if (!block_size || !output || !size || (key_size && !key) || (!key_size && parameters->algorithm != KDF_HKDF)) {
    return kCCParamError;
  }
  if (parameters->algorithm == KDF_HKDF) {
    uint8_t extracted[MAX_DIGEST_SIZE];
    CCHKDFExtract(parameters, digest, key, key_size, extracted, block_size);
    return CCHKDFExpand(parameters, digest, extracted, block_size, output, size) == kCCSuccess ? kCCSuccess : kCCParamError;
  }
  CCHmacContext *context = CCHmacCreate(digest, key, key_size);
  switch (parameters->algorithm) {
    case KDF_PBKDF2:
      derive_with_rounds(context, block_size, &parameters->salt, parameters->rounds, output, size);
      break;
    case KDF_COUNTER: {
      uint8_t zero = 0;
      uint32_t bits = htonl((uint32_t) (size * 8));
      struct part parts[] = {parameters->salt, {&zero, sizeof(zero)}, parameters->context, {&bits, sizeof(bits)}};
      derive_with_hmac(context, block_size, parts, 4, false, output, size);
      break;
    }
    case KDF_COUNTER_FIXED:
      derive_with_hmac(context, block_size, &parameters->context, 1, false, output, size);
      break;
    case KDF_X963:
      derive_x963(digest, &PART(key), &parameters->context, output, size);
      break;
  }
  CCHmacDestroy(context);
  return kCCSuccess;
}

CCStatus CCKeyDerivationHMac(CCKDFAlgorithm algorithm, CCDigestAlgorithm digest, unsigned rounds, const void *key, size_t key_size, const void *label, size_t label_size,
                             const void *context, size_t context_size, const void *iv, size_t iv_size, const void *salt, size_t salt_size, void *output, size_t size) {
  CCKDFParametersRef parameters;
  CCStatus status;
  switch (algorithm) {
    case KDF_PBKDF2:
      status = CCKDFParametersCreatePbkdf2(&parameters, rounds, salt, salt_size);
      break;
    case KDF_COUNTER:
      status = CCKDFParametersCreateCtrHmac(&parameters, label, label_size, context, context_size);
      break;
    case KDF_COUNTER_FIXED:
      status = CCKDFParametersCreateCtrHmacFixed(&parameters, context, context_size);
      break;
    case KDF_HKDF:
      status = CCKDFParametersCreateHkdf(&parameters, salt, salt_size, context, context_size);
      break;
    default:
      return kCCUnimplemented;
  }
  if (status == kCCSuccess) {
    status = CCDeriveKey(parameters, digest, key, key_size, output, size);
    CCKDFParametersDestroy(parameters);
  }
  return status;
}

CCRNGStatus CCRandomUniform(uint64_t bound, uint64_t *random) {
  if (bound == 0) {
    return kCCRNGFailure;
  }
  uint64_t mask = bound == 1 ? 0 : UINT64_MAX >> __builtin_clzll(bound - 1);
  do { // on average less than two times
    CCRNGStatus status = CCRandomGenerateBytes(random, sizeof(*random));
    if (status != kCCSuccess) {
      return status;
    }
    *random &= mask;
  } while (*random >= bound);
  return kCCSuccess;
}
