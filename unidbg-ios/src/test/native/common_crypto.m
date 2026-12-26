#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonCryptoError.h>
#import <CommonCrypto/CommonKeyDerivation.h>
#import <CommonCrypto/CommonSymmetricKeywrap.h>
#import <dlfcn.h>
#import <stdbool.h>
#import <stdint.h>
#import <stdlib.h>
#import <string.h>

// What CommonCrypto of iOS 7.1.2 does wrong, and native/ios/repairs corrects. The functions return 0 on macOS as
// well, but for crypto_part_of_block.

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define FUNCTION(name) typeof(name) *name##_ = dlsym(RTLD_DEFAULT, #name)
#define EQUALS(bytes, text) (!memcmp(bytes, text, sizeof(text) - 1))

static uint8_t zeros[64], key[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
static const char data[] = "0123456789abcdef0123456789abcdef0123456789";

API int crypto_lengths() {
  uint8_t output[64], back[64];
  size_t size = 0;
  // Without a padding there have to be whole blocks
  CHECK(CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, key, 16, zeros, data, 16, output, sizeof(output), &size) == kCCSuccess && size == 16);
  CHECK(EQUALS(output, "\x28\x15\x67\xab\x2f\x4c\xf0\xd7\x3d\x31\x98\x22\x5b\x8b\x83\x93"));
  for (size_t length = 0; length <= 40; length++) {
    bool whole = length % 16 == 0;
    for (CCOperation operation = kCCEncrypt; operation <= kCCDecrypt; operation++) {
      CHECK(CCCrypt(operation, kCCAlgorithmAES, 0, key, 16, zeros, data, length, output, sizeof(output), &size) == (whole ? kCCSuccess : kCCAlignmentError) && size == length / 16 * 16);
    }

    size_t encrypted = 0;
    CHECK(CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 16, zeros, data, length, output, sizeof(output), &encrypted) == kCCSuccess && encrypted == length / 16 * 16 + 16);
    CHECK(CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 16, zeros, output, encrypted, back, sizeof(back), &size) == kCCSuccess && size == length && !memcmp(back, data, length));
  }
  return 0;
}

/** What there is of a block that is not whole cannot be decrypted. macOS gives what is in the memory. */
API int crypto_part_of_block() {
  for (size_t length = 1; length <= 40; length++) {
    uint8_t output[64];
    size_t size = 0;
    CCCryptorRef cryptor;
    CHECK(CCCryptorCreate(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 16, zeros, &cryptor) == kCCSuccess);
    CHECK(CCCryptorUpdate(cryptor, data, length, output, sizeof(output), &size) == kCCSuccess);
    CHECK(length % 16 == 0 || CCCryptorFinal(cryptor, output + size, sizeof(output) - size, &size) == kCCAlignmentError);
    CCCryptorRelease(cryptor);
  }
  return 0;
}

/** Data that ends with none, such as that of another key, is given whole. */
API int crypto_wrong_padding() {
  for (CCOptions mode = 0; mode <= kCCOptionECBMode; mode += kCCOptionECBMode) {
    for (size_t length = 16; length <= 32; length += 16) {
      uint8_t encrypted[32], output[32];
      size_t size;
      CHECK(CCCrypt(kCCEncrypt, kCCAlgorithmAES, mode, key, 16, zeros, data, length, encrypted, sizeof(encrypted), &size) == kCCSuccess);
      CHECK(CCCrypt(kCCDecrypt, kCCAlgorithmAES, mode | kCCOptionPKCS7Padding, key, 16, zeros, encrypted, length, output, length, &size) == kCCSuccess && size == length && !memcmp(output, data, length));
      CHECK(CCCrypt(kCCDecrypt, kCCAlgorithmAES, mode | kCCOptionPKCS7Padding, key, 16, zeros, encrypted, length, output, length - 1, &size) == kCCBufferTooSmall);
    }
  }
  return 0;
}

/** It used no key at all when the algorithm has none of that size. */
API int crypto_key_sizes() {
  static const struct { CCAlgorithm algorithm; size_t least, most, step; } sizes[] = {
    {kCCAlgorithmAES, 16, 32, 8}, {kCCAlgorithmDES, 8, 8, 1}, {kCCAlgorithm3DES, 24, 24, 1}, {kCCAlgorithmCAST, 5, 16, 1}
  };
  uint8_t output[64];
  size_t written;
  for (int i = 0; i < sizeof(sizes) / sizeof(*sizes); i++) {
    for (size_t size = 0; size <= sizeof(key); size++) {
      bool allowed = size >= sizes[i].least && size <= sizes[i].most && (size - sizes[i].least) % sizes[i].step == 0;
      CCCryptorRef cryptor = (CCCryptorRef) key;
      CHECK(CCCrypt(kCCEncrypt, sizes[i].algorithm, kCCOptionPKCS7Padding, key, size, zeros, data, 5, output, sizeof(output), &written) == (allowed ? kCCSuccess : kCCKeySizeError));
      CHECK(CCCryptorCreate(kCCDecrypt, sizes[i].algorithm, 0, key, size, zeros, &cryptor) == (allowed ? kCCSuccess : kCCKeySizeError));
      CHECK(allowed == (cryptor != NULL));
      CCCryptorRelease(cryptor);
    }
  }
  return 0;
}

API int crypto_authentication() {
  uint8_t output[40];
  CCHmac(kCCHmacAlgSHA256, NULL, 0, "a message", 9, output);
  CHECK(EQUALS(output, "\xfd\xd6\xc1\x29\xaf\xa9\x38\x48\x76\x8f\xe4\x7e\x62\x0d\x00\xeb\xb3\x44\x50\x9a\xba\x66\xf5\x85\x3c\xab\x74\x8b\x32\x51\x97\x3f"));

  CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, NULL, 0, kCCPRFHmacAlgSHA256, 3, output, sizeof(output)) == kCCSuccess);
  CHECK(EQUALS(output, "\x02\x04\x8c\xe0\x1c\xff\x51\x05\x3a\xa4\x00\x2a\x47\xf6\xce\x3d\x1e\x12\x3a\x76\xa6\xb1\x78\xa8\x79\x0d\x8b\x7c\x09\x06\x36\x06\x83\x30\x4e\x31\x32\xbe\x42\x33"));
  CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, NULL, 0, key, 8, kCCPRFHmacAlgSHA1, 3, output, sizeof(output)) == kCCParamError);
  CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, key, 8, kCCPRFHmacAlgSHA1, 0, output, sizeof(output)) == kCCParamError);
  CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, key, 8, kCCPRFHmacAlgSHA1, 3, output, 0) == kCCParamError);
  CHECK(CCKeyDerivationPBKDF(kCCPBKDF2, "password", 8, key, 8, 99, 3, output, sizeof(output)) == kCCParamError);
  return 0;
}

static int wrap(const uint8_t *iv, size_t length, uint8_t *output, size_t *size) {
  return CCSymmetricKeyWrap(kCCWRAPAES, iv, CCrfc3394_ivLen, key, 16, (const uint8_t *) data, length, output, size);
}

static int unwrap(const uint8_t *iv, const uint8_t *wrapped, size_t length, uint8_t *output, size_t *size) {
  return CCSymmetricKeyUnwrap(kCCWRAPAES, iv, CCrfc3394_ivLen, key, 16, wrapped, length, output, size);
}

API int crypto_key_wrap() {
  static const uint8_t own_iv[] = {1, 2, 3, 4, 5, 6, 7, 8}, secret[] = {0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
  uint8_t output[64], back[64];
  size_t size = sizeof(output);
  // The first is the one of RFC 3394
  CHECK(CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, key, 16, secret, sizeof(secret), output, &size) == kCCSuccess && size == 24);
  CHECK(EQUALS(output, "\x1f\xa6\x8b\x0a\x81\x12\xb4\x47\xae\xf3\x4b\xd8\xfb\x5a\x7b\x82\x9d\x3e\x86\x23\x71\xd2\xcf\xe5"));
  size = sizeof(output);
  CHECK(CCSymmetricKeyWrap(kCCWRAPAES, own_iv, sizeof(own_iv), key, 16, secret, sizeof(secret), output, &size) == kCCSuccess && size == 24);
  CHECK(EQUALS(output, "\x1f\x01\x67\xd5\x1c\x8f\x6e\x4e\xb1\xf0\x28\x6f\x52\xcf\x9c\xf9\x7d\x90\x4b\xaf\x9d\xdd\xa8\xa4"));
  size = sizeof(back);
  CHECK(unwrap(own_iv, output, 24, back, &size) == kCCSuccess && size == 16 && !memcmp(back, secret, 16));
  size = sizeof(back);
  CHECK(unwrap(CCrfc3394_iv, output, 24, back, &size) == kCCDecodeError);

  for (size_t length = 0; length <= 40; length++) {
    size = sizeof(output);
    if (length < 16 || length % 8) {
      CHECK(wrap(CCrfc3394_iv, length, output, &size) == kCCParamError);
    } else {
      CHECK(wrap(CCrfc3394_iv, length, output, &size) == kCCSuccess && size == length + 8 && CCSymmetricWrappedSize(kCCWRAPAES, length) == size && CCSymmetricUnwrappedSize(kCCWRAPAES, size) == length);
      size_t back_size = sizeof(back);
      CHECK(unwrap(CCrfc3394_iv, output, size, back, &back_size) == kCCSuccess && back_size == length && !memcmp(back, data, length));
    }
    size = sizeof(back);
    CHECK(unwrap(CCrfc3394_iv, (const uint8_t *) data, length, back, &size) == kCCDecodeError);
  }

  // It does not write behind the end
  size = 16;
  CHECK(wrap(CCrfc3394_iv, 16, output, &size) != kCCSuccess);
  size = sizeof(output);
  CHECK(wrap(CCrfc3394_iv, 24, output, &size) == kCCSuccess);
  memset(back, 0x88, sizeof(back));
  size = 16;
  CHECK(unwrap(CCrfc3394_iv, output, 32, back, &size) != kCCSuccess && back[16] == 0x88 && back[23] == 0x88);
  return 0;
}

// The functions for keys of elliptic curves and of RSA are not in the headers

typedef void *Cryptor;
enum { EXPORT_BINARY = 0, KEY_PUBLIC = 0, KEY_PRIVATE = 1, PADDING_OAEP = 1002 };

int CCECCryptorGeneratePair(size_t bits, Cryptor *public, Cryptor *private);
int CCECCryptorImportKey(uint32_t format, const void *bytes, size_t size, uint32_t type, Cryptor *key);
int CCECCryptorExportKey(uint32_t format, void *bytes, size_t *size, uint32_t type, Cryptor key);
int CCECCryptorCreateFromData(size_t bits, const void *x, size_t x_size, const void *y, size_t y_size, Cryptor *key);
int CCECCryptorSignHash(Cryptor private, const void *hash, size_t size, void *signature, size_t *signature_size);
int CCECCryptorVerifyHash(Cryptor public, const void *hash, size_t size, const void *signature, size_t signature_size, uint32_t *valid);
int CCECCryptorComputeSharedSecret(Cryptor private, Cryptor public, void *secret, size_t *size);
void CCECCryptorRelease(Cryptor key);
int CCRSACryptorGeneratePair(size_t bits, uint32_t exponent, Cryptor *public, Cryptor *private);
int CCRSACryptorEncrypt(Cryptor public, uint32_t padding, const void *plain, size_t plain_size, void *encrypted, size_t *encrypted_size, const void *tag, size_t tag_size, uint32_t digest);
int CCRSACryptorDecrypt(Cryptor private, uint32_t padding, const void *encrypted, size_t encrypted_size, void *plain, size_t *plain_size, const void *tag, size_t tag_size, uint32_t digest);
void CCRSACryptorRelease(Cryptor key);

/** @return whether a signature of a digest is valid for another one */
static bool verify(typeof(CCECCryptorVerifyHash) *verify_hash, Cryptor public, uint8_t *digest, size_t size, int changed, const void *signature, size_t signature_size) {
  uint32_t valid = 0;
  digest[changed] ^= 1;
  int status = verify_hash(public, digest, size, signature, signature_size, &valid);
  digest[changed] ^= 1;
  return status == kCCSuccess && valid;
}

API int crypto_curves() {
  FUNCTION(CCECCryptorGeneratePair); FUNCTION(CCECCryptorImportKey); FUNCTION(CCECCryptorExportKey); FUNCTION(CCECCryptorCreateFromData); FUNCTION(CCECCryptorSignHash);
  FUNCTION(CCECCryptorVerifyHash); FUNCTION(CCECCryptorComputeSharedSecret); FUNCTION(CCECCryptorRelease);
  static const size_t curves[] = {192, 224, 256, 384, 521};
  for (int i = 0; i < sizeof(curves) / sizeof(*curves); i++) {
    Cryptor public, private, other, other_private, imported;
    size_t bytes = (curves[i] + 7) / 8, size = 300;
    uint8_t exported[300], secret[66], other_secret[66], digest[64], signature[300];
    CHECK(CCECCryptorGeneratePair_(curves[i], &public, &private) == kCCSuccess && CCECCryptorGeneratePair_(curves[i], &other, &other_private) == kCCSuccess);
    CHECK(CCECCryptorExportKey_(EXPORT_BINARY, exported, &size, KEY_PRIVATE, private) == kCCSuccess && size == 3 * bytes + 1);
    CHECK(CCECCryptorImportKey_(EXPORT_BINARY, exported, size, KEY_PRIVATE, &imported) == kCCSuccess);
    size_t secret_size = sizeof(secret), other_size = sizeof(other_secret);
    CHECK(CCECCryptorComputeSharedSecret_(imported, other, secret, &secret_size) == kCCSuccess && secret_size == bytes);
    CCECCryptorRelease_(imported);
    size = sizeof(exported);
    CHECK(CCECCryptorExportKey_(EXPORT_BINARY, exported, &size, KEY_PUBLIC, public) == kCCSuccess && size == 2 * bytes + 1 && exported[0] == 4);
    CHECK(CCECCryptorImportKey_(EXPORT_BINARY, exported, size, KEY_PUBLIC, &imported) == kCCSuccess);
    CHECK(CCECCryptorComputeSharedSecret_(other_private, imported, other_secret, &other_size) == kCCSuccess && other_size == bytes && !memcmp(secret, other_secret, bytes));
    CCECCryptorRelease_(imported);
    CHECK(CCECCryptorCreateFromData_(curves[i], exported + 1, bytes, exported + 1 + bytes, bytes, &imported) == kCCSuccess);

    // As many bits of a digest count as the order of the curve has
    for (int j = 0; j < sizeof(digest); j++) {
      digest[j] = j * 3 + 200;
    }
    for (size_t digest_size = 20; digest_size <= sizeof(digest); digest_size += 4) {
      size_t signature_size = sizeof(signature);
      CHECK(CCECCryptorSignHash_(private, digest, digest_size, signature, &signature_size) == kCCSuccess);
      uint32_t valid = 0;
      CHECK(CCECCryptorVerifyHash_(imported, digest, digest_size, signature, signature_size, &valid) == kCCSuccess && valid);
      CHECK(!verify(CCECCryptorVerifyHash_, public, digest, digest_size, (int) (digest_size < bytes ? digest_size : bytes < 64 ? bytes : 64) - 1, signature, signature_size));
      CHECK(digest_size <= bytes || verify(CCECCryptorVerifyHash_, public, digest, digest_size, (int) bytes, signature, signature_size));
    }
    CCECCryptorRelease_(imported);

    // A point that is not on the curve
    exported[2 * bytes] ^= 1;
    CHECK(CCECCryptorImportKey_(EXPORT_BINARY, exported, size, KEY_PUBLIC, &imported) != kCCSuccess);
    CCECCryptorRelease_(public);
    CCECCryptorRelease_(private);
    CCECCryptorRelease_(other);
    CCECCryptorRelease_(other_private);
  }
  static const size_t unknown[] = {0, 100, 255, 257, 512, 1024};
  for (int i = 0; i < sizeof(unknown) / sizeof(*unknown); i++) {
    Cryptor public, private;
    CHECK(CCECCryptorGeneratePair_(unknown[i], &public, &private) != kCCSuccess);
  }
  for (size_t size = 0; size < 200; size++) {
    uint8_t bytes[200] = {4, 1};
    Cryptor imported;
    CHECK(CCECCryptorImportKey_(EXPORT_BINARY, bytes, size, KEY_PUBLIC, &imported) != kCCSuccess);
  }
  return 0;
}

/** The padding needs twice the size of the digest and two more. */
API int crypto_oaep() {
  FUNCTION(CCRSACryptorGeneratePair); FUNCTION(CCRSACryptorEncrypt); FUNCTION(CCRSACryptorDecrypt); FUNCTION(CCRSACryptorRelease);
  static const struct { uint32_t digest; size_t size; } digests[] = {{8, 20}, {9, 28}, {10, 32}, {11, 48}, {12, 64}};
  Cryptor public, private;
  CHECK(CCRSACryptorGeneratePair_(1024, 65537, &public, &private) == kCCSuccess);
  for (int i = 0; i < sizeof(digests) / sizeof(*digests); i++) {
    long most = 128 - 2 * (long) digests[i].size - 2;
    for (long length = 0; length <= 42; length += 21) {
      uint8_t encrypted[128], back[128];
      size_t size = sizeof(encrypted), back_size = sizeof(back);
      int status = CCRSACryptorEncrypt_(public, PADDING_OAEP, data, length, encrypted, &size, "", 0, digests[i].digest);
      CHECK((status == kCCSuccess) == (length <= most));
      CHECK(status || CCRSACryptorDecrypt_(private, PADDING_OAEP, encrypted, size, back, &back_size, "", 0, digests[i].digest) == kCCSuccess && back_size == length && !memcmp(back, data, length));
    }
  }
  CCRSACryptorRelease_(public);
  CCRSACryptorRelease_(private);
  return 0;
}
