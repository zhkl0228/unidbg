#include <CommonCrypto/CommonCryptor.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "secure_transport.h"

// The suites with AES-GCM (RFC 5288, RFC 5289) for SecureTransport of iOS 7.1, as iOS 9 has them. The handshake knows what
// they mean, but not the part that encrypts a record: Apple left it out of the library, and the suites out of its list, which
// ../repairs/Security.s adds. Many servers take no others with TLS 1.2.

CCCryptorStatus CCCryptorGCMOneshotEncrypt(CCAlgorithm, const void *key, size_t, const void *iv, size_t, const void *aad, size_t, const void *input, size_t, void *output, void *tag, size_t);
CCCryptorStatus CCCryptorGCMOneshotDecrypt(CCAlgorithm, const void *key, size_t, const void *iv, size_t, const void *aad, size_t, const void *input, size_t, void *output, const void *tag, size_t);

#pragma mark Inside Security of iOS 7.1.2

typedef struct {
  uint32_t algorithm, type;
  uint8_t key_size, iv_size, block_size;
} Parameters; // SSLSymmetricCipherParams

typedef struct {
  const Parameters *parameters;
  int (*finish)(void *state);
} Algorithm; // SSLSymmetricCipher, the rest of which only the functions for a record use

typedef struct {
  const void *mac;
  const Algorithm *algorithm;
  void *mac_state[2];
  void *state;
  bool encrypts;
  uint64_t sequence; // number of the next record
  bool ready;
  uint8_t mac_secret[48];
} Cipher; // CipherContext

typedef struct Waiting {
  struct Waiting *next;
  size_t sent, length;
  uint8_t data[];
} Waiting; // WaitingRecord

typedef struct {
  void *read, *write;
  const void *connection;
  Buffer partial;
  size_t partial_size;
  Waiting *queue;
  uint16_t suite;
  const void *mac;
  const Algorithm *algorithm;
  Cipher reading, writing, next_reading, next_writing, previous_writing;
  bool datagram;
  uint32_t version;
} Records; // SSLRecordInternalContext

_Static_assert(offsetof(Records, writing) == 192 && offsetof(Cipher, mac_secret) == 0x39 && offsetof(Records, version) == 644, "layout");

enum { AEAD = 2 }; // type of a cipher
enum { AES_128_GCM = 7, AES_256_GCM = 8 }; // SSL_CipherAlgorithm
enum { SHA256 = 3, SHA384 = 4 }; // HMAC_Algs
enum { PSK = 19 }; // KeyExchangeMethod
enum { DECRYPTION_FAIL = -10006 }; // errSSLRecordDecryptionFail, for which the other side gets bad_record_mac
enum { TLS_1_2 = 0x303 }; // version

static int algorithm_of(SSLCipherSuite suite) {
  return ((int (*)(SSLCipherSuite)) (LIBRARY + 0x13be0))(suite);
}

static int mac_of(SSLCipherSuite suite) {
  return ((int (*)(SSLCipherSuite)) (LIBRARY + 0x13494))(suite);
}

static int key_exchange_of(SSLCipherSuite suite) {
  return ((int (*)(SSLCipherSuite)) (LIBRARY + 0x12fcc))(suite);
}

static bool is_gcm(SSLCipherSuite suite) {
  int algorithm = algorithm_of(suite);
  return algorithm == AES_128_GCM || algorithm == AES_256_GCM;
}

#pragma mark Suites

/**
 * Writes the suites of a client into its hello.
 *
 * @param data NULL to only count the bytes
 */
static size_t offer_suites(SSLContextRef context, uint8_t *data) {
  const SSLCipherSuite *suites = FIELD(context, SSLCipherSuite *, 784);
  size_t size = 0;
  for (size_t i = 0; i < FIELD(context, size_t, 792); i++) {
    if (is_gcm(suites[i]) && FIELD(context, uint32_t, 68) != TLS_1_2) { // the latest version that it takes
      continue;
    }
    if (data) {
      data[size] = suites[i] >> 8;
      data[size + 1] = suites[i];
    }
    size += 2;
  }
  return size;
}

/** @return the suite, or 0xffff when the version that both sides have does not know it */
static uint32_t choose_suite(SSLContextRef context, SSLCipherSuite suite) {
  bool with_sha2 = mac_of(suite) >= SHA256 && key_exchange_of(suite) != PSK; // RFC 5246, RFC 5487
  return FIELD(context, uint32_t, 56) != TLS_1_2 && (is_gcm(suite) || with_sha2) ? 0xffff : suite;
}

#pragma mark Records

enum { SALT_SIZE = 4, EXPLICIT_SIZE = 8, TAG_SIZE = 16, HEADER_SIZE = 5 };

typedef struct {
  size_t key_size;
  uint8_t key[kCCKeySizeAES256], salt[SALT_SIZE];
} State;

static int finish(void *state) {
  free(state);
  return 0;
}

static const Parameters parameters = {.type = AEAD};
static const Algorithm gcm = {&parameters, finish};

static int (*set_other_ciphers)(Records *, uint16_t suite, bool server, Buffer keys);
static int (*read_other_record)(uint8_t type, Buffer *contents, Records *);
static int (*write_other_record)(Record, Records *);

static void set_cipher(Cipher *cipher, bool encrypts, size_t key_size, const uint8_t *key, const uint8_t *salt) {
  State *state = malloc(sizeof *state);
  state->key_size = key_size;
  memcpy(state->key, key, key_size);
  memcpy(state->salt, salt, SALT_SIZE);
  *cipher = (Cipher) {.algorithm = &gcm, .state = state, .encrypts = encrypts, .ready = true};
}

/** @param keys more than are needed here, as many as with CBC */
static int set_ciphers(Records *records, uint16_t suite, bool server, Buffer keys) {
  if (!is_gcm(suite)) {
    return set_other_ciphers(records, suite, server, keys);
  }
  size_t size = algorithm_of(suite) == AES_256_GCM ? kCCKeySizeAES256 : kCCKeySizeAES128;
  const uint8_t *salts = keys.data + 2 * size;
  records->suite = suite;
  records->mac = NULL;
  records->algorithm = &gcm;
  set_cipher(server ? &records->next_reading : &records->next_writing, !server, size, keys.data, salts);
  set_cipher(server ? &records->next_writing : &records->next_reading, server, size, keys.data + size, salts + SALT_SIZE);
  return 0;
}

static uint8_t *put(uint8_t *data, int size, uint64_t number) {
  for (int i = size; i--; number >>= 8) {
    data[i] = number;
  }
  return data + size;
}

/** What is authenticated with the contents of a record. */
typedef struct {
  uint8_t iv[SALT_SIZE + EXPLICIT_SIZE], header[8 + 1 + 2 + 2];
} Additional;

static Additional additional_of(const Cipher *cipher, const uint8_t *explicit_iv, uint8_t type, uint32_t version, size_t size) {
  Additional additional;
  memcpy(additional.iv, ((State *) cipher->state)->salt, SALT_SIZE);
  memcpy(additional.iv + SALT_SIZE, explicit_iv, EXPLICIT_SIZE);
  put(put(put(put(additional.header, 8, cipher->sequence), 1, type), 2, version), 2, size);
  return additional;
}

static int read_record(uint8_t type, Buffer *contents, Records *records) {
  const Cipher *cipher = &records->reading;
  if (cipher->algorithm != &gcm) {
    return read_other_record(type, contents, records);
  }
  if (contents->length < EXPLICIT_SIZE + TAG_SIZE) {
    return DECRYPTION_FAIL;
  }
  const State *state = cipher->state;
  uint8_t *data = contents->data + EXPLICIT_SIZE;
  size_t size = contents->length - EXPLICIT_SIZE - TAG_SIZE;
  Additional additional = additional_of(cipher, contents->data, type, records->version, size);
  *contents = (Buffer) {size, data};
  return CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, state->key, state->key_size, additional.iv, sizeof additional.iv, additional.header, sizeof additional.header,
                                    data, size, data, data + size, TAG_SIZE) == kCCSuccess ? 0 : DECRYPTION_FAIL;
}

static int write_record(Record record, Records *records) {
  Cipher *cipher = &records->writing;
  if (cipher->algorithm != &gcm) {
    return write_other_record(record, records);
  }
  const State *state = cipher->state;
  size_t size = record.contents.length, payload = EXPLICIT_SIZE + size + TAG_SIZE;
  Waiting *waiting = malloc(sizeof *waiting + HEADER_SIZE + payload);
  *waiting = (Waiting) {.length = HEADER_SIZE + payload};
  uint8_t *explicit_iv = put(put(put(waiting->data, 1, record.type), 2, record.version), 2, payload);
  uint8_t *data = put(explicit_iv, EXPLICIT_SIZE, cipher->sequence);
  Additional additional = additional_of(cipher, explicit_iv, record.type, record.version, size);
  CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, state->key, state->key_size, additional.iv, sizeof additional.iv, additional.header, sizeof additional.header,
                             record.contents.data, size, data, data + size, TAG_SIZE);
  Waiting **end = &records->queue;
  while (*end) {
    end = &(*end)->next;
  }
  *end = waiting;
  cipher->sequence++;
  return 0;
}

__attribute__((constructor)) static void set_functions() {
  FUNCTIONS[OFFER_SUITES] = offer_suites;
  FUNCTIONS[CHOOSE_SUITE] = choose_suite;

  void **layer = (void **) (LIBRARY + 0x5f970); // SSLRecordLayerInternal
  set_other_ciphers = layer[2];
  layer[2] = set_ciphers;
  void **tls = (void **) (LIBRARY + 0x5d610); // Tls1RecordCallouts
  read_other_record = tls[0];
  tls[0] = read_record;
  write_other_record = tls[1];
  tls[1] = write_record;
}
