#import <CommonCrypto/CommonCrypto.h>
#import "security.h"

// The functions for keys since iOS 10. The old system has the keys, and CommonCrypto the operations.

SecKeyRef SecKeyCreateFromAttributeDictionary(CFDictionaryRef attributes); // makes the keys that come out of the keychain
CFDictionaryRef SecKeyCopyAttributeDictionary(SecKeyRef key);
OSStatus SecKeyCopyPublicBytes(SecKeyRef key, CFDataRef *bytes);

// What CommonCrypto of iOS 7.1 exports without a header

CCCryptorStatus CCCryptorGCM(CCOperation operation, CCAlgorithm algorithm, const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size, const void *in, size_t in_size, void *out, const void *tag, size_t *tag_size);

typedef struct CCECCryptor *CCECCryptorRef;
enum { ccECKeyPublic, ccECKeyPrivate };

CCCryptorStatus CCECCryptorImportKey(uint32_t format, const void *data, size_t size, uint32_t type, CCECCryptorRef *key); // format 0 is that of ANSI X9.63
CCCryptorStatus CCECCryptorComputeSharedSecret(CCECCryptorRef private, CCECCryptorRef public, void *out, size_t *out_size);
void CCECCryptorRelease(CCECCryptorRef key);

#pragma mark Algorithms

#define EACH_HASH(X, name, id) X(name##SHA1, id ":SHA1") X(name##SHA224, id ":SHA224") X(name##SHA256, id ":SHA256") X(name##SHA384, id ":SHA384") X(name##SHA512, id ":SHA512")
#define EACH_PSS(X, name, id) X(name##SHA1, id ":SHA1:SHA1:20") X(name##SHA224, id ":SHA224:SHA224:24") X(name##SHA256, id ":SHA256:SHA256:32") X(name##SHA384, id ":SHA384:SHA384:48") X(name##SHA512, id ":SHA512:SHA512:64")
#define EACH_GCM(X, name, id) X(name##SHA1AESGCM, id ":SHA1:AESGCM") X(name##SHA224AESGCM, id ":SHA224:AESGCM") X(name##SHA256AESGCM, id ":SHA256:AESGCM") X(name##SHA384AESGCM, id ":SHA384:AESGCM") X(name##SHA512AESGCM, id ":SHA512:AESGCM")
#define EACH_GCM_IV(X, name, id) X(name##SHA224AESGCM, id ":SHA224:AESGCM-KDFIV") X(name##SHA256AESGCM, id ":SHA256:AESGCM-KDFIV") X(name##SHA384AESGCM, id ":SHA384:AESGCM-KDFIV") X(name##SHA512AESGCM, id ":SHA512:AESGCM-KDFIV")
#define ALGORITHMS(X) \
  X(RSASignatureRaw, "sign:RSA:raw") \
  X(RSASignatureDigestPKCS1v15Raw, "sign:RSA:digest-PKCS1v15") \
  EACH_HASH(X, RSASignatureDigestPKCS1v15, "sign:RSA:digest-PKCS1v15") \
  EACH_HASH(X, RSASignatureMessagePKCS1v15, "sign:RSA:message-PKCS1v15") \
  EACH_PSS(X, RSASignatureDigestPSS, "sign:RSA:digest-PSS") \
  EACH_PSS(X, RSASignatureMessagePSS, "sign:RSA:message-PSS") \
  X(ECDSASignatureRFC4754, "sign:ECDSA:RFC4754") \
  X(ECDSASignatureDigestX962, "sign:ECDSA:digest-X962") \
  X(ECDSASignatureDigestRFC4754, "sign:ECDSA:digest-RFC4754") \
  EACH_HASH(X, ECDSASignatureDigestX962, "sign:ECDSA:digest-X962") \
  EACH_HASH(X, ECDSASignatureDigestRFC4754, "sign:ECDSA:digest-RFC4754") \
  EACH_HASH(X, ECDSASignatureMessageX962, "sign:ECDSA:message-X962") \
  EACH_HASH(X, ECDSASignatureMessageRFC4754, "sign:ECDSA:message-RFC4754") \
  X(RSAEncryptionRaw, "encrypt:RSA:raw") \
  X(RSAEncryptionPKCS1, "encrypt:RSA:PKCS1") \
  EACH_HASH(X, RSAEncryptionOAEP, "encrypt:RSA:OAEP") \
  EACH_GCM(X, RSAEncryptionOAEP, "encrypt:RSA:OAEP") \
  EACH_GCM(X, ECIESEncryptionStandardX963, "encrypt:ECIES:ECDH:KDFX963") \
  EACH_GCM(X, ECIESEncryptionCofactorX963, "encrypt:ECIES:ECDHC:KDFX963") \
  EACH_GCM_IV(X, ECIESEncryptionStandardVariableIVX963, "encrypt:ECIES:ECDH:KDFX963") \
  EACH_GCM_IV(X, ECIESEncryptionCofactorVariableIVX963, "encrypt:ECIES:ECDHC:KDFX963") \
  X(ECDHKeyExchangeStandard, "keyexchange:ECDH") \
  X(ECDHKeyExchangeCofactor, "keyexchange:ECDHC") \
  EACH_HASH(X, ECDHKeyExchangeStandardX963, "keyexchange:ECDH:KDFX963") \
  EACH_HASH(X, ECDHKeyExchangeCofactorX963, "keyexchange:ECDHC:KDFX963")

#define DEFINE(name, id) const SecKeyAlgorithm kSecKeyAlgorithm##name = CFSTR("algid:" id);
ALGORITHMS(DEFINE)
#define ELEMENT(name, id) @"algid:" id,

const SecKeyKeyExchangeParameter kSecKeyKeyExchangeParameterRequestedSize = CFSTR("requestedSize");
const SecKeyKeyExchangeParameter kSecKeyKeyExchangeParameterSharedInfo = CFSTR("sharedInfo");

typedef struct {
  const char *name;
  size_t size;
  unsigned char *(*make)(const void *data, CC_LONG size, unsigned char *digest);
  const char *info; // what is before the digest in a signature of PKCS #1
  size_t info_size;
} Hash;

#define SHA2_INFO(sequence, id, size) sequence "\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02" id "\x05\x00\x04" size, 19

static const Hash hashes[] = {
  {"SHA1", CC_SHA1_DIGEST_LENGTH, CC_SHA1, "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14", 15},
  {"SHA224", CC_SHA224_DIGEST_LENGTH, CC_SHA224, SHA2_INFO("\x30\x2d", "\x04", "\x1c")},
  {"SHA256", CC_SHA256_DIGEST_LENGTH, CC_SHA256, SHA2_INFO("\x30\x31", "\x01", "\x20")},
  {"SHA384", CC_SHA384_DIGEST_LENGTH, CC_SHA384, SHA2_INFO("\x30\x41", "\x02", "\x30")},
  {"SHA512", CC_SHA512_DIGEST_LENGTH, CC_SHA512, SHA2_INFO("\x30\x51", "\x03", "\x40")},
};

/** The parts of the text of an algorithm. */
typedef struct {
  BOOL known, rsa, message, pss, plain, gcm, gcm_iv; // plain: the signature is r and s without DER
  NSString *operation, *scheme;
  const Hash *hash; // NULL for none
} Algorithm;

static Algorithm parse(SecKeyAlgorithm algorithm) {
  static NSSet *all;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    all = [[NSSet alloc] initWithObjects:ALGORITHMS(ELEMENT) nil];
  });
  Algorithm parsed = {[all containsObject:ID(algorithm)]};
  if (!parsed.known) {
    return parsed;
  }
  NSArray<NSString *> *parts = [ID(algorithm) componentsSeparatedByString:@":"];
  parsed.operation = parts[1];
  parsed.rsa = [parts[2] isEqual:@"RSA"];
  parsed.scheme = parts.count > 3 ? parts[3] : @"";
  parsed.message = [parsed.scheme hasPrefix:@"message-"];
  parsed.pss = [parsed.scheme hasSuffix:@"-PSS"];
  parsed.plain = [parsed.scheme hasSuffix:@"RFC4754"];
  parsed.gcm_iv = [parts.lastObject isEqual:@"AESGCM-KDFIV"];
  parsed.gcm = parsed.gcm_iv || [parts.lastObject isEqual:@"AESGCM"];
  for (NSUInteger i = 0; i < sizeof(hashes) / sizeof(*hashes) && !parsed.hash; i++) {
    parsed.hash = [parts containsObject:@(hashes[i].name)] ? &hashes[i] : NULL;
  }
  return parsed;
}

static NSData *digest(const Hash *hash, NSData *data) {
  NSMutableData *digest = [NSMutableData dataWithLength:hash->size];
  hash->make(data.bytes, (CC_LONG) data.length, digest.mutableBytes);
  return digest;
}

/** The mask of MGF1 and the key of ANSI X9.63 are both made of numbered digests. */
static NSData *derive(const Hash *hash, NSData *secret, NSData *info, uint32_t counter, size_t size) {
  NSMutableData *derived = [NSMutableData data];
  while (derived.length < size) {
    uint32_t number = CFSwapInt32HostToBig(counter++);
    NSMutableData *input = [NSMutableData dataWithData:secret];
    [input appendBytes:&number length:sizeof(number)];
    [input appendData:info];
    [derived appendData:digest(hash, input)];
  }
  derived.length = size;
  return derived;
}

static NSData *part(NSData *data, NSUInteger start, NSUInteger size) {
  return [data subdataWithRange:NSMakeRange(start, size)];
}

static NSData *joined(NSData *first, NSData *second) {
  NSMutableData *all = [NSMutableData dataWithData:first];
  [all appendData:second];
  return all;
}

static NSData *random_data(size_t size) {
  NSMutableData *data = [NSMutableData dataWithLength:size];
  arc4random_buf(data.mutableBytes, size);
  return data;
}

#pragma mark Errors

/** What newer systems say of an algorithm that is none for a key, and of the point of another curve. */
static void fail_unsupported(CFErrorRef *error, SecKeyRef key, SecKeyAlgorithm algorithm) {
  security_fail(error, errSecParam, @"%@: algorithm not supported by the key %@", algorithm, ID(key));
}

#pragma mark Keys

static NSDictionary *attributes_of(SecKeyRef key) {
  return CFBridgingRelease(SecKeyCopyAttributeDictionary(key));
}

static BOOL is(NSDictionary *attributes, CFStringRef name, CFStringRef value) {
  return [[attributes[ID(name)] description] isEqual:ID(value)]; // which is a number or text
}

static SecKeyRef create_key(NSData *data, CFStringRef type, CFStringRef class) {
  return SecKeyCreateFromAttributeDictionary((__bridge CFDictionaryRef) @{ID(kSecAttrKeyType): ID(type), ID(kSecAttrKeyClass): ID(class), ID(kSecValueData): data});
}

SecKeyRef SecKeyCreateWithData(CFDataRef data, CFDictionaryRef given, CFErrorRef *error) {
  NSDictionary *attributes = (__bridge NSDictionary *) given;
  id type = attributes[ID(kSecAttrKeyType)], class = attributes[ID(kSecAttrKeyClass)];
  BOOL rsa = is(attributes, kSecAttrKeyType, kSecAttrKeyTypeRSA), private = is(attributes, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
  NSString *kind = private ? @"private" : @"public";
  if (!type) {
    security_fail(error, errSecParam, @"Unsupported key type: %@", type);
    return NULL;
  }
  if (!private && !is(attributes, kSecAttrKeyClass, kSecAttrKeyClassPublic)) {
    security_fail(error, errSecParam, @"Unsupported key class: %@", class);
    return NULL;
  }
  if (!rsa && !is(attributes, kSecAttrKeyType, kSecAttrKeyTypeEC)) {
    security_fail(error, errSecParam, @"Unsupported %@ key type: %@ (algorithm: %@)", kind, type, type);
    return NULL;
  }
  SecKeyRef key = create_key((__bridge NSData *) data, rsa ? kSecAttrKeyTypeRSA : kSecAttrKeyTypeEC, private ? kSecAttrKeyClassPrivate : kSecAttrKeyClassPublic);
  if (!key) {
    security_fail(error, errSecParam, @"%@ %@ key creation from data failed", rsa ? @"RSA" : @"EC", kind);
  }
  return key;
}

/** What the keys that this process made in the Secure Enclave are protected with, by their labels. */
static NSMutableDictionary *enclave_keys(void) {
  static NSMutableDictionary *keys;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    keys = [NSMutableDictionary new];
  });
  return keys;
}

static NSDictionary *default_protection(void) {
  return CFBridgingRelease(SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleAlways, 0, NULL));
}

/** A key that says that it is in the Secure Enclave is a common one here, which only does not tell its number. @return its access control, nil for another key */
static id enclave_protection(NSDictionary *attributes) {
  if (!is(attributes, kSecAttrKeyType, kSecAttrKeyTypeEC) || !is(attributes, kSecAttrKeyClass, kSecAttrKeyClassPrivate)) {
    return nil;
  }
  id label = attributes[ID(kSecAttrApplicationLabel)];
  @synchronized (enclave_keys()) {
    if (enclave_keys()[label]) {
      return enclave_keys()[label];
    }
  }
  CFTypeRef item = NULL; // which another run may have made
  SecItemCopyMatching((__bridge CFDictionaryRef) @{ID(kSecClass): ID(kSecClassKey), ID(kSecAttrApplicationLabel): label, ID(kSecAttrTokenID): ID(kSecAttrTokenIDSecureEnclave), ID(kSecReturnAttributes): @YES}, &item);
  NSDictionary *found = CFBridgingRelease(item);
  return found ? found[ID(kSecAttrAccessControl)] ?: default_protection() : nil;
}

#define FLAG(condition) ((condition) ? @YES : @NO)

/** The old system tells the same of a public RSA key as of a private one. */
CFDictionaryRef SecKeyCopyAttributes(SecKeyRef key) {
  NSMutableDictionary *attributes = [NSMutableDictionary dictionaryWithDictionary:attributes_of(key)];
  BOOL private = is(attributes, kSecAttrKeyClass, kSecAttrKeyClassPrivate), rsa = is(attributes, kSecAttrKeyType, kSecAttrKeyTypeRSA);
  [attributes addEntriesFromDictionary:@{ID(kSecAttrCanEncrypt): FLAG(!private), ID(kSecAttrCanDecrypt): FLAG(private || rsa), ID(kSecAttrCanDerive): FLAG(private && !rsa), ID(kSecAttrCanSign): FLAG(private),
                                         ID(kSecAttrCanVerify): FLAG(!private), ID(kSecAttrCanWrap): FLAG(!private), ID(kSecAttrCanUnwrap): FLAG(private)}];
  id protection = enclave_protection(attributes);
  if (protection) {
    [attributes removeObjectsForKeys:@[ID(kSecValueData), @"asen", @"sens", @"snrc", @"unwp", @"vyrc"]];
    [attributes addEntriesFromDictionary:@{ID(kSecAttrTokenID): ID(kSecAttrTokenIDSecureEnclave), ID(kSecAttrAccessControl): protection, ID(kSecAttrCanDecrypt): @NO, @"extr": @NO, @"modi": @NO, @"next": @YES}];
  }
  return (CFDictionaryRef) CFBridgingRetain(attributes);
}

CFDataRef SecKeyCopyExternalRepresentation(SecKeyRef key, CFErrorRef *error) {
  NSDictionary *attributes = attributes_of(key);
  if (enclave_protection(attributes)) {
    security_fail(error, errSecUnimplemented, @"export not implemented for key %@", ID(key));
    return NULL;
  }
  return (CFDataRef) CFBridgingRetain(attributes[ID(kSecValueData)]);
}

static NSData *public_data(SecKeyRef key) {
  CFDataRef data = NULL;
  SecKeyCopyPublicBytes(key, &data);
  return CFBridgingRelease(data);
}

SecKeyRef SecKeyCopyPublicKey(SecKeyRef key) {
  return create_key(public_data(key), is(attributes_of(key), kSecAttrKeyType, kSecAttrKeyTypeRSA) ? kSecAttrKeyTypeRSA : kSecAttrKeyTypeEC, kSecAttrKeyClassPublic);
}

SecKeyRef SecKeyCreateRandomKey(CFDictionaryRef parameters, CFErrorRef *error) {
  NSMutableDictionary *all = [NSMutableDictionary dictionaryWithDictionary:(__bridge NSDictionary *) parameters];
  id token = all[ID(kSecAttrTokenID)];
  if (token) {
    if (![token isEqual:ID(kSecAttrTokenIDSecureEnclave)]) {
      security_fail(error, errSecItemNotFound, @"Failed to generate keypair");
      return NULL;
    }
    id size = all[ID(kSecAttrKeySizeInBits)] ?: @256;
    if (!is(all, kSecAttrKeyType, kSecAttrKeyTypeEC) || ![@[@256, @384] containsObject:size]) {
      security_fail(error, errSecParam, @"Failed to generate keypair");
      return NULL;
    }
    all[ID(kSecAttrKeySizeInBits)] = size;
    // It is kept there unless it is told otherwise
    NSMutableDictionary *private = [NSMutableDictionary dictionaryWithDictionary:@{ID(kSecAttrIsPermanent): @YES}];
    [private addEntriesFromDictionary:all[ID(kSecPrivateKeyAttrs)]];
    all[ID(kSecPrivateKeyAttrs)] = private;
  }
  SecKeyRef public = NULL, private = NULL;
  OSStatus status = SecKeyGeneratePair((__bridge CFDictionaryRef) all, &public, &private);
  if (status != errSecSuccess) {
    security_fail(error, status, @"failed to generate key");
    return NULL;
  }
  CFRelease(public);
  if (token) {
    @synchronized (enclave_keys()) {
      enclave_keys()[attributes_of(private)[ID(kSecAttrApplicationLabel)]] = all[ID(kSecPrivateKeyAttrs)][ID(kSecAttrAccessControl)] ?: default_protection();
    }
  }
  return private;
}

#pragma mark RSA

/** The bare operation of a key. @return a block, or nil for a number that is not below the modulus */
static NSData *rsa_crypt(SecKeyRef key, NSData *data) {
  size_t size = SecKeyGetBlockSize(key);
  if (data.length > size) {
    return nil;
  }
  NSData *block = joined([NSMutableData dataWithLength:size - data.length], data);
  NSMutableData *result = [NSMutableData dataWithLength:size];
  BOOL private = is(attributes_of(key), kSecAttrKeyClass, kSecAttrKeyClassPrivate);
  OSStatus status = (private ? SecKeyRawSign : SecKeyEncrypt)(key, kSecPaddingNone, block.bytes, size, result.mutableBytes, &size);
  return status == errSecSuccess ? result : nil;
}

/** @return a block of PKCS #1, or nil when the data is too long for it */
static NSData *rsa_pad(NSData *data, size_t size, BOOL sign) {
  if (data.length + 11 > size) {
    return nil;
  }
  NSMutableData *block = [NSMutableData dataWithLength:size - data.length];
  unsigned char *bytes = block.mutableBytes;
  bytes[1] = sign ? 1 : 2;
  for (NSUInteger i = 2; i < block.length - 1; i++) {
    bytes[i] = sign ? 0xff : 1 + arc4random_uniform(255);
  }
  [block appendData:data];
  return block;
}

/** @return the data in a block for an encryption, or nil when it is none */
static NSData *rsa_unpad(NSData *block) {
  const unsigned char *bytes = block.bytes;
  NSUInteger end = 2;
  while (end < block.length && bytes[end]) {
    end++;
  }
  return bytes[0] == 0 && bytes[1] == 2 && end >= 10 && end < block.length ? part(block, end + 1, block.length - end - 1) : nil;
}

static NSData *xored(NSData *first, NSData *second) {
  NSMutableData *result = [NSMutableData dataWithData:first];
  for (NSUInteger i = 0; i < result.length; i++) {
    ((unsigned char *) result.mutableBytes)[i] ^= ((const unsigned char *) second.bytes)[i];
  }
  return result;
}

static NSData *pss_digest(const Hash *hash, NSData *digested, NSData *salt) {
  return digest(hash, joined(joined([NSMutableData dataWithLength:8], digested), salt));
}

/** The number has one bit less than the modulus, of which the length is a multiple of 8. */
static NSData *pss_encode(const Hash *hash, NSData *digested, size_t size) {
  NSData *salt = random_data(hash->size), *digest = pss_digest(hash, digested, salt);
  NSMutableData *block = [NSMutableData dataWithLength:size - 2 * hash->size - 2];
  [block appendBytes:"\x01" length:1];
  [block appendData:salt];
  NSMutableData *result = [NSMutableData dataWithData:xored(block, derive(hash, digest, nil, 0, block.length))];
  *(unsigned char *) result.mutableBytes &= 0x7f;
  [result appendData:digest];
  [result appendBytes:"\xbc" length:1];
  return result;
}

static BOOL pss_matches(const Hash *hash, NSData *digested, NSData *encoded) {
  NSUInteger size = encoded.length - hash->size - 1;
  NSData *digest = part(encoded, size, hash->size);
  NSMutableData *block = [NSMutableData dataWithData:xored(part(encoded, 0, size), derive(hash, digest, nil, 0, size))];
  *(unsigned char *) block.mutableBytes &= 0x7f;
  NSMutableData *start = [NSMutableData dataWithLength:size - hash->size - 1];
  [start appendBytes:"\x01" length:1];
  return ((const unsigned char *) encoded.bytes)[encoded.length - 1] == 0xbc && [part(block, 0, start.length) isEqual:start]
         && [pss_digest(hash, digested, part(block, start.length, hash->size)) isEqual:digest];
}

/** @return what the private key turns into the signature, or nil when it is too long */
static NSData *rsa_encode(Algorithm algorithm, NSData *data, size_t size) {
  if (algorithm.pss) {
    return pss_encode(algorithm.hash, data, size);
  }
  if ([algorithm.scheme isEqual:@"raw"]) {
    return data;
  }
  if (algorithm.hash) { // it tells the length of the data, which may be another one than that of the digest
    NSMutableData *info = [NSMutableData dataWithBytes:algorithm.hash->info length:algorithm.hash->info_size];
    unsigned char *bytes = info.mutableBytes;
    bytes[1] = info.length - 2 + data.length;
    bytes[info.length - 1] = data.length;
    [info appendData:data];
    data = info;
  }
  return rsa_pad(data, size, YES);
}

static NSData *without_zeros(NSData *number) {
  const unsigned char *bytes = number.bytes;
  NSUInteger start = 0;
  while (start < number.length && !bytes[start]) {
    start++;
  }
  return part(number, start, number.length - start);
}

static BOOL rsa_matches(Algorithm algorithm, NSData *data, NSData *signature, SecKeyRef key) {
  size_t size = SecKeyGetBlockSize(key);
  SecKeyRef public = SecKeyCopyPublicKey(key); // since the private key verifies as well
  NSData *decrypted = signature.length == size ? rsa_crypt(public, signature) : nil;
  CFRelease(public);
  if (!decrypted) {
    return NO;
  }
  if (algorithm.pss) {
    return pss_matches(algorithm.hash, data, decrypted);
  }
  if ([algorithm.scheme isEqual:@"raw"]) {
    return [without_zeros(decrypted) isEqual:data];
  }
  return [rsa_encode(algorithm, data, size) isEqual:decrypted];
}

/** @return nil when the data is too long */
static NSData *oaep_encode(const Hash *hash, NSData *data, size_t size) {
  if (data.length + 2 * hash->size + 2 > size) {
    return nil;
  }
  NSMutableData *block = [NSMutableData dataWithData:digest(hash, [NSData data])]; // of the label, which is empty
  [block increaseLengthBy:size - data.length - 2 * hash->size - 2];
  [block appendBytes:"\x01" length:1];
  [block appendData:data];
  NSData *seed = random_data(hash->size), *masked = xored(block, derive(hash, seed, nil, 0, block.length));
  return joined(joined([NSMutableData dataWithLength:1], xored(seed, derive(hash, masked, nil, 0, hash->size))), masked);
}

/** @return nil for a block that is not one of these */
static NSData *oaep_decode(const Hash *hash, NSData *encoded) {
  NSUInteger start = 1 + hash->size;
  NSData *masked = part(encoded, start, encoded.length - start), *seed = xored(part(encoded, 1, hash->size), derive(hash, masked, nil, 0, hash->size));
  NSData *block = xored(masked, derive(hash, seed, nil, 0, masked.length));
  const unsigned char *bytes = block.bytes;
  NSUInteger end = hash->size;
  while (end < block.length && !bytes[end]) {
    end++;
  }
  if (*(const unsigned char *) encoded.bytes || ![part(block, 0, hash->size) isEqual:digest(hash, [NSData data])] || end == block.length || bytes[end] != 1) {
    return nil;
  }
  return part(block, end + 1, block.length - end - 1);
}

static NSData *rsa_encrypt(SecKeyRef key, Algorithm algorithm, NSData *data, CFErrorRef *error) {
  size_t size = SecKeyGetBlockSize(key);
  NSData *encoded = algorithm.hash ? oaep_encode(algorithm.hash, data, size) : [algorithm.scheme isEqual:@"raw"] ? data : rsa_pad(data, size, NO);
  NSData *result = encoded ? rsa_crypt(key, encoded) : nil;
  if (!result) {
    security_fail(error, errSecParam, @"RSAencrypt wrong input size (err -23)");
  }
  return result;
}

static NSData *rsa_decrypt(SecKeyRef key, Algorithm algorithm, NSData *data, CFErrorRef *error) {
  NSData *result = rsa_crypt(key, data);
  if (result && ![algorithm.scheme isEqual:@"raw"]) {
    result = algorithm.hash ? oaep_decode(algorithm.hash, result) : rsa_unpad(result);
  }
  if (!result) {
    security_fail(error, errSecParam, @"RSAdecrypt wrong input (err -27)");
  }
  return result;
}

#pragma mark Elliptic curves

static size_t coordinate_size(SecKeyRef key) {
  return (public_data(key).length - 1) / 2;
}

static NSData *ec_sign(SecKeyRef key, NSData *digest) {
  NSMutableData *signature = [NSMutableData dataWithLength:160]; // the longest one has 139 bytes
  size_t size = signature.length;
  SecKeyRawSign(key, kSecPaddingPKCS1, digest.bytes, digest.length, signature.mutableBytes, &size);
  signature.length = size;
  return signature;
}

static BOOL ec_verify(SecKeyRef key, NSData *digest, NSData *signature) {
  return SecKeyRawVerify(key, kSecPaddingPKCS1, digest.bytes, digest.length, signature.bytes, signature.length) == errSecSuccess;
}

/** @return r and s in the length of the key each, for a signature of our own */
static NSData *plain_signature(NSData *der, size_t size) {
  const unsigned char *bytes = der.bytes;
  NSMutableData *plain = [NSMutableData dataWithLength:2 * size];
  NSUInteger position = bytes[1] == 0x81 ? 3 : 2;
  for (int i = 1; i <= 2; i++) {
    NSUInteger length = bytes[position + 1], start = position + 2, zeros = length > size ? length - size : 0;
    [plain replaceBytesInRange:NSMakeRange(i * size - (length - zeros), length - zeros) withBytes:bytes + start + zeros];
    position = start + length;
  }
  return plain;
}

static NSData *der_number(NSData *number) {
  number = without_zeros(number);
  BOOL zero = !number.length || (*(const unsigned char *) number.bytes & 0x80); // for a number that is not negative
  return joined([NSData dataWithBytes:(unsigned char[]) {0x02, number.length + zero, 0} length:2 + zero], number);
}

static NSData *der_signature(NSData *plain) {
  size_t size = plain.length / 2;
  NSData *numbers = joined(der_number(part(plain, 0, size)), der_number(part(plain, size, size)));
  unsigned char length = numbers.length;
  return joined(length < 0x80 ? [NSData dataWithBytes:(unsigned char[]) {0x30, length} length:2] : [NSData dataWithBytes:(unsigned char[]) {0x30, 0x81, length} length:3], numbers);
}

/** @return nil for a point that is none of the curve of the key */
static NSData *shared_secret(SecKeyRef key, NSData *point) {
  CCECCryptorRef private = NULL, public = NULL;
  NSData *data = attributes_of(key)[ID(kSecValueData)];
  NSMutableData *secret = [NSMutableData dataWithLength:coordinate_size(key)];
  size_t size = secret.length;
  CCECCryptorImportKey(0, data.bytes, data.length, ccECKeyPrivate, &private);
  BOOL done = point.length == 2 * size + 1 && CCECCryptorImportKey(0, point.bytes, point.length, ccECKeyPublic, &public) == kCCSuccess;
  if (done) {
    done = CCECCryptorComputeSharedSecret(private, public, secret.mutableBytes, &size) == kCCSuccess;
    CCECCryptorRelease(public);
  }
  CCECCryptorRelease(private);
  return done ? secret : nil;
}

#pragma mark Encryption of any length

enum { TAG_SIZE = 16, IV_SIZE = 16 };

static NSData *gcm(CCOperation operation, NSData *key, NSData *iv, NSData *aad, NSData *data, NSMutableData *tag) {
  NSMutableData *result = [NSMutableData dataWithLength:data.length + 1]; // so that there is an address for no data as well
  size_t size = TAG_SIZE;
  tag.length = TAG_SIZE;
  CCCryptorGCM(operation, kCCAlgorithmAES128, key.bytes, key.length, iv.bytes, iv.length, aad.bytes, aad.length, data.bytes ?: result.mutableBytes, data.length, result.mutableBytes, tag.mutableBytes, &size);
  result.length = data.length;
  return result;
}

static NSData *gcm_encrypt(NSData *key, NSData *iv, NSData *aad, NSData *data) {
  NSMutableData *tag = [NSMutableData data];
  NSData *encrypted = gcm(kCCEncrypt, key, iv, aad, data, tag);
  return joined(encrypted, tag);
}

/** @return nil when the tag at the end is another one */
static NSData *gcm_decrypt(NSData *key, NSData *iv, NSData *aad, NSData *data) {
  NSUInteger size = data.length - TAG_SIZE;
  NSMutableData *tag = [NSMutableData data];
  NSData *decrypted = gcm(kCCDecrypt, key, iv, aad, part(data, 0, size), tag);
  return [tag isEqual:part(data, size, TAG_SIZE)] ? decrypted : nil;
}

/** The key for AES comes first, encrypted with OAEP. */
static NSData *wrap_encrypt(SecKeyRef key, Algorithm algorithm, NSData *data, CFErrorRef *error) {
  NSData *session = random_data(SecKeyGetBlockSize(key) >= 512 ? kCCKeySizeAES256 : kCCKeySizeAES128);
  NSData *wrapped = rsa_encrypt(key, algorithm, session, error);
  return wrapped ? joined(wrapped, gcm_encrypt(session, [NSMutableData dataWithLength:IV_SIZE], public_data(key), data)) : nil;
}

static NSData *wrap_decrypt(SecKeyRef key, Algorithm algorithm, NSData *data, CFErrorRef *error) {
  size_t size = SecKeyGetBlockSize(key);
  if (data.length < size + TAG_SIZE) {
    security_fail(error, errSecParam, @"RSA-WRAP too short input data");
    return nil;
  }
  NSData *session = rsa_decrypt(key, algorithm, part(data, 0, size), error);
  if (!session) {
    return nil;
  }
  NSData *decrypted = gcm_decrypt(session, [NSMutableData dataWithLength:IV_SIZE], public_data(key), part(data, size, data.length - size));
  if (!decrypted) {
    security_fail(error, errSecParam, @"RSA-WRAP: Failed to aes-gcm decrypt data (err -69)");
  }
  return decrypted;
}

/** The key for AES, and what is after it the initialization vector. */
static NSData *ecies_key(Algorithm algorithm, NSData *secret, NSData *point) {
  size_t size = secret.length > 32 ? kCCKeySizeAES256 : kCCKeySizeAES128;
  NSData *derived = derive(algorithm.hash, secret, point, 1, algorithm.gcm_iv ? size + IV_SIZE : size);
  return algorithm.gcm_iv ? derived : joined(derived, [NSMutableData dataWithLength:IV_SIZE]);
}

/** The point of a key that is made for this comes first. The header says that the key of the owner is authenticated as well, but it is not. */
static NSData *ecies_encrypt(SecKeyRef key, Algorithm algorithm, NSData *data) {
  NSData *owner = public_data(key);
  SecKeyRef public = NULL, private = NULL;
  SecKeyGeneratePair((__bridge CFDictionaryRef) @{ID(kSecAttrKeyType): ID(kSecAttrKeyTypeEC), ID(kSecAttrKeySizeInBits): attributes_of(key)[ID(kSecAttrKeySizeInBits)]}, &public, &private);
  NSData *point = public_data(public), *derived = ecies_key(algorithm, shared_secret(private, owner), point);
  CFRelease(public);
  CFRelease(private);
  NSUInteger key_size = derived.length - IV_SIZE;
  return joined(point, gcm_encrypt(part(derived, 0, key_size), part(derived, key_size, IV_SIZE), nil, data));
}

static NSData *ecies_decrypt(SecKeyRef key, Algorithm algorithm, SecKeyAlgorithm name, NSData *data, CFErrorRef *error) {
  NSData *owner = public_data(key);
  NSUInteger size = owner.length;
  if (data.length < size + TAG_SIZE) {
    security_fail(error, errSecParam, @"%@: too small input packet for ECIES decrypt", ID(key));
    return nil;
  }
  NSData *point = part(data, 0, size), *secret = shared_secret(key, point);
  if (!secret) {
    fail_unsupported(error, key, name);
    return nil;
  }
  NSData *derived = ecies_key(algorithm, secret, point);
  NSUInteger key_size = derived.length - IV_SIZE;
  NSData *decrypted = gcm_decrypt(part(derived, 0, key_size), part(derived, key_size, IV_SIZE), nil, part(data, size, data.length - size));
  if (!decrypted) {
    security_fail(error, errSecParam, @"ECIES: Failed to aes-gcm decrypt data (err -69)");
  }
  return decrypted;
}

#pragma mark Operations

Boolean SecKeyIsAlgorithmSupported(SecKeyRef key, SecKeyOperationType operation, SecKeyAlgorithm name) {
  Algorithm algorithm = parse(name);
  NSDictionary *attributes = attributes_of(key);
  BOOL private = is(attributes, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
  if (!algorithm.known || algorithm.rsa != is(attributes, kSecAttrKeyType, kSecAttrKeyTypeRSA)) {
    return NO;
  }
  if (algorithm.rsa && algorithm.hash && (algorithm.pss || ![algorithm.operation isEqual:@"sign"]) && SecKeyGetBlockSize(key) < 2 * algorithm.hash->size + 2) {
    return NO; // the padding alone would not fit
  }
  switch (operation) {
    case kSecKeyOperationTypeSign:
      return private && [algorithm.operation isEqual:@"sign"];
    case kSecKeyOperationTypeVerify:
      return (algorithm.rsa || !private) && [algorithm.operation isEqual:@"sign"];
    case kSecKeyOperationTypeEncrypt:
      return !private && [algorithm.operation isEqual:@"encrypt"];
    case kSecKeyOperationTypeDecrypt:
      return (private || (algorithm.rsa && !algorithm.gcm)) && [algorithm.operation isEqual:@"encrypt"];
    case kSecKeyOperationTypeKeyExchange:
      return private && [algorithm.operation isEqual:@"keyexchange"];
  }
  return NO;
}

static BOOL check_supported(SecKeyRef key, SecKeyOperationType operation, SecKeyAlgorithm algorithm, CFErrorRef *error) {
  if (SecKeyIsAlgorithmSupported(key, operation, algorithm)) {
    return YES;
  }
  fail_unsupported(error, key, algorithm);
  return NO;
}

/** @return what is signed: a digest, or for some algorithms any data. It is nil for a digest of another length. */
static NSData *to_sign(Algorithm algorithm, CFDataRef data, CFErrorRef *error) {
  if (algorithm.message) {
    return digest(algorithm.hash, (__bridge NSData *) data);
  }
  if (!algorithm.rsa && algorithm.hash && (size_t) CFDataGetLength(data) != algorithm.hash->size) {
    security_fail(error, errSecParam, @"bad digest size for signing with algorithm algid:sign:ECDSA:digest-X962:%s", algorithm.hash->name);
    return nil;
  }
  return (__bridge NSData *) data;
}

CFDataRef SecKeyCreateSignature(SecKeyRef key, SecKeyAlgorithm name, CFDataRef data, CFErrorRef *error) {
  if (!check_supported(key, kSecKeyOperationTypeSign, name, error)) {
    return NULL;
  }
  Algorithm algorithm = parse(name);
  NSData *digest = to_sign(algorithm, data, error), *signature = nil;
  if (!digest) {
    return NULL;
  }
  if (algorithm.rsa) {
    NSData *encoded = rsa_encode(algorithm, digest, SecKeyGetBlockSize(key));
    signature = encoded ? rsa_crypt(key, encoded) : nil;
    if (!signature) {
      security_fail(error, errSecParam, @"RSAsign wrong input size (err -23)");
    }
  } else {
    signature = ec_sign(key, digest);
    if (algorithm.plain) {
      signature = plain_signature(signature, coordinate_size(key));
    }
  }
  return (CFDataRef) CFBridgingRetain(signature);
}

Boolean SecKeyVerifySignature(SecKeyRef key, SecKeyAlgorithm name, CFDataRef data, CFDataRef signature, CFErrorRef *error) {
  if (!check_supported(key, kSecKeyOperationTypeVerify, name, error)) {
    return NO;
  }
  Algorithm algorithm = parse(name);
  NSData *digest = to_sign(algorithm, data, error), *given = (__bridge NSData *) signature;
  if (!digest) {
    return NO;
  }
  if (algorithm.rsa) {
    if (!rsa_matches(algorithm, digest, given, key)) {
      security_fail(error, errSecVerifyFailed, @"RSA signature verification failed, no match");
      return NO;
    }
    return YES;
  }
  if (algorithm.plain) {
    if (given.length != 2 * coordinate_size(key)) {
      security_fail(error, errSecVerifyFailed, @"Wrong ECDSA RFC4754 signature");
      return NO;
    }
    given = der_signature(given);
  }
  if (!ec_verify(key, digest, given)) {
    security_fail(error, errSecVerifyFailed, @"EC signature verification failed, no match");
    return NO;
  }
  return YES;
}

CFDataRef SecKeyCreateEncryptedData(SecKeyRef key, SecKeyAlgorithm name, CFDataRef plaintext, CFErrorRef *error) {
  if (!check_supported(key, kSecKeyOperationTypeEncrypt, name, error)) {
    return NULL;
  }
  Algorithm algorithm = parse(name);
  NSData *data = (__bridge NSData *) plaintext;
  return (CFDataRef) CFBridgingRetain(!algorithm.rsa ? ecies_encrypt(key, algorithm, data) : (algorithm.gcm ? wrap_encrypt : rsa_encrypt)(key, algorithm, data, error));
}

CFDataRef SecKeyCreateDecryptedData(SecKeyRef key, SecKeyAlgorithm name, CFDataRef ciphertext, CFErrorRef *error) {
  if (!check_supported(key, kSecKeyOperationTypeDecrypt, name, error)) {
    return NULL;
  }
  Algorithm algorithm = parse(name);
  NSData *data = (__bridge NSData *) ciphertext;
  return (CFDataRef) CFBridgingRetain(!algorithm.rsa ? ecies_decrypt(key, algorithm, name, data, error) : (algorithm.gcm ? wrap_decrypt : rsa_decrypt)(key, algorithm, data, error));
}

CFDataRef SecKeyCopyKeyExchangeResult(SecKeyRef key, SecKeyAlgorithm name, SecKeyRef public, CFDictionaryRef parameters, CFErrorRef *error) {
  if (!check_supported(key, kSecKeyOperationTypeKeyExchange, name, error)) {
    return NULL;
  }
  Algorithm algorithm = parse(name);
  NSDictionary *attributes = attributes_of(public), *given = (__bridge NSDictionary *) parameters;
  if (!is(attributes, kSecAttrKeyType, kSecAttrKeyTypeEC) || !is(attributes, kSecAttrKeyClass, kSecAttrKeyClassPublic)) {
    fail_unsupported(error, key, name);
    return NULL;
  }
  NSNumber *size = given[ID(kSecKeyKeyExchangeParameterRequestedSize)];
  if (algorithm.hash && ![size isKindOfClass:NSNumber.class]) {
    security_fail(error, errSecParam, @"kSecKeyKeyExchangeParameterRequestedSize is missing");
    return NULL;
  }
  if (algorithm.hash && !size.unsignedIntegerValue) {
    security_fail(error, errSecParam, @"ECDHKeyExchange wrong input (-7)");
    return NULL;
  }
  NSData *secret = shared_secret(key, public_data(public));
  if (!secret) {
    security_fail(error, errSecDecode, @"ECpriv failed to compute shared secret (err -1)");
    return NULL;
  }
  return (CFDataRef) CFBridgingRetain(algorithm.hash ? derive(algorithm.hash, secret, given[ID(kSecKeyKeyExchangeParameterSharedInfo)], 1, size.unsignedIntegerValue) : secret);
}
