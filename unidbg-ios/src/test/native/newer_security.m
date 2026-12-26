#import <CommonCrypto/CommonCrypto.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import "certificates.h"
#import "security_vectors.h"

// What systems after iOS 7.1 added to Security. The functions up to newer_certificates return 0 on macOS as well; there the
// policies for a trust are stricter, and the keychain is that of the user.

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define ID(value) ((__bridge id) (value))
#define COUNT(array) (sizeof(array) / sizeof(*(array)))

static NSData *data_of(const char *text) {
  return [NSData dataWithBytes:text length:strlen(text)];
}

static NSData *decoded(const char *base64) {
  return [[NSData alloc] initWithBase64EncodedString:@(base64) options:0];
}

static CFErrorRef error; // of the last call

/** @return what the last call said of its failure, after the status */
static NSString *failure() {
  NSError *last = CFBridgingRelease(error);
  error = NULL;
  return [last.domain isEqual:NSOSStatusErrorDomain] ? [NSString stringWithFormat:@"%ld %@", (long) last.code, last.userInfo[@"NSDescription"] ?: last.localizedDescription] : last.description;
}

#pragma mark Keys

static id make_key(NSData *data, id type, id class) {
  return CFBridgingRelease(SecKeyCreateWithData((__bridge CFDataRef) data, (__bridge CFDictionaryRef) @{ID(kSecAttrKeyType): type, ID(kSecAttrKeyClass): class}, &error));
}

static id find_key(const char *name, BOOL private) {
  for (int i = 0; i < COUNT(keys); i++) {
    if (!strcmp(keys[i].name, name)) {
      return make_key(decoded(private ? keys[i].private : keys[i].public), name[0] == 'r' ? ID(kSecAttrKeyTypeRSA) : ID(kSecAttrKeyTypeECSECPrimeRandom), private ? ID(kSecAttrKeyClassPrivate) : ID(kSecAttrKeyClassPublic));
    }
  }
  return nil;
}

static id random_key(NSDictionary *parameters) {
  return CFBridgingRelease(SecKeyCreateRandomKey((__bridge CFDictionaryRef) parameters, &error));
}

static NSData *external(id key) {
  return CFBridgingRelease(SecKeyCopyExternalRepresentation((__bridge SecKeyRef) key, &error));
}

static id public_key(id key) {
  return CFBridgingRelease(SecKeyCopyPublicKey((__bridge SecKeyRef) key));
}

static NSDictionary *attributes_of(id key) {
  return CFBridgingRelease(SecKeyCopyAttributes((__bridge SecKeyRef) key));
}

#define EC ID(kSecAttrKeyTypeECSECPrimeRandom)
#define RSA ID(kSecAttrKeyTypeRSA)
#define PUBLIC ID(kSecAttrKeyClassPublic)
#define PRIVATE ID(kSecAttrKeyClassPrivate)

API int newer_keys() {
  @autoreleasepool {
    for (int i = 0; i < COUNT(keys); i++) {
      BOOL rsa = keys[i].name[0] == 'r';
      int size = atoi(keys[i].name + (rsa ? 3 : 2));
      id private = find_key(keys[i].name, YES), public = find_key(keys[i].name, NO);
      CHECK(private && public && [external(private) isEqual:decoded(keys[i].private)] && [external(public) isEqual:decoded(keys[i].public)]);
      CHECK([external(public_key(private)) isEqual:decoded(keys[i].public)] && [external(public_key(public)) isEqual:decoded(keys[i].public)]);
      CHECK(SecKeyGetBlockSize((__bridge SecKeyRef) private) == (size + 7) / 8 && SecKeyGetBlockSize((__bridge SecKeyRef) public) == (size + 7) / 8);
      NSDictionary *attributes = attributes_of(private), *others = attributes_of(public);
      CHECK([attributes[ID(kSecAttrKeySizeInBits)] intValue] == size && [others[ID(kSecAttrKeySizeInBits)] intValue] == size);
      CHECK([attributes[ID(kSecAttrKeyType)] isEqual:rsa ? RSA : EC] && [attributes[ID(kSecAttrKeyClass)] isEqual:PRIVATE] && [others[ID(kSecAttrKeyClass)] isEqual:PUBLIC]);
      CHECK([attributes[ID(kSecAttrApplicationLabel)] length] == 20 && [attributes[ID(kSecAttrApplicationLabel)] isEqual:others[ID(kSecAttrApplicationLabel)]]);
      CHECK([attributes[ID(kSecAttrCanSign)] boolValue] && ![attributes[ID(kSecAttrCanVerify)] boolValue] && [attributes[ID(kSecAttrCanDerive)] boolValue] == !rsa);
      CHECK(![others[ID(kSecAttrCanSign)] boolValue] && [others[ID(kSecAttrCanVerify)] boolValue] && [others[ID(kSecAttrCanEncrypt)] boolValue]);
    }

    for (id size in @[@256, @384, @521]) {
      id key = random_key(@{ID(kSecAttrKeyType): EC, ID(kSecAttrKeySizeInBits): size});
      NSUInteger bytes = ([size intValue] + 7) / 8;
      CHECK(key && external(key).length == 3 * bytes + 1 && external(public_key(key)).length == 2 * bytes + 1);
      CHECK([external(make_key(external(key), EC, PRIVATE)) isEqual:external(key)]);
    }
    CHECK([attributes_of(random_key(@{ID(kSecAttrKeyType): RSA, ID(kSecAttrKeySizeInBits): @1024}))[ID(kSecAttrKeySizeInBits)] intValue] == 1024);
    CHECK(!random_key(@{ID(kSecAttrKeyType): EC, ID(kSecAttrKeySizeInBits): @255}) && [failure() hasPrefix:@"-50 "]);
    CHECK(!random_key(@{ID(kSecAttrKeyType): RSA, ID(kSecAttrKeySizeInBits): @100}) && [failure() hasPrefix:@"-50 "]);
  }
  return 0;
}

API int newer_key_data() {
  @autoreleasepool {
    NSData *private = decoded(keys[2].private), *public = decoded(keys[2].public), *zeros = [NSMutableData dataWithLength:65];
    CHECK(!make_key(private, EC, PUBLIC) && [failure() isEqual:@"-50 EC public key creation from data failed"]);
    CHECK(!make_key(public, EC, PRIVATE) && [failure() isEqual:@"-50 EC private key creation from data failed"]);
    CHECK(!make_key(zeros, RSA, PUBLIC) && [failure() isEqual:@"-50 RSA public key creation from data failed"]);
    CHECK(!make_key(zeros, RSA, PRIVATE) && [failure() isEqual:@"-50 RSA private key creation from data failed"]);
    CHECK(!make_key(public, EC, @"7") && [failure() isEqual:@"-50 Unsupported key class: 7"]);
    CHECK(!make_key(public, @"99", PUBLIC) && [failure() isEqual:@"-50 Unsupported public key type: 99 (algorithm: 99)"]);
    CHECK(!SecKeyCreateWithData((__bridge CFDataRef) public, (__bridge CFDictionaryRef) @{}, &error) && [failure() isEqual:@"-50 Unsupported key type: (null)"]);
    CHECK(!SecKeyCreateWithData((__bridge CFDataRef) public, (__bridge CFDictionaryRef) @{}, NULL));
    // A point has to be on the curve
    NSMutableData *beside = [public mutableCopy];
    ((uint8_t *) beside.mutableBytes)[64] ^= 1;
    CHECK(!make_key(beside, EC, PUBLIC) && [failure() isEqual:@"-50 EC public key creation from data failed"]);
  }
  return 0;
}

static NSString *unsupported(const char *algorithm, id key) {
  return [NSString stringWithFormat:@"-50 %s: algorithm not supported by the key %@", algorithm, key];
}

static NSData *digest(NSString *hash) {
  uint8_t output[CC_SHA512_DIGEST_LENGTH];
  NSDictionary *sizes = @{@"SHA1": @20, @"SHA224": @28, @"SHA256": @32, @"SHA384": @48, @"SHA512": @64};
  int size = [sizes[hash] intValue];
  (size == 20 ? CC_SHA1 : size == 28 ? CC_SHA224 : size == 32 ? CC_SHA256 : size == 48 ? CC_SHA384 : CC_SHA512)(MESSAGE, strlen(MESSAGE), output);
  return [NSData dataWithBytes:output length:size];
}

/** An algorithm for digests is given one of the message, and those that do not name a hash the message itself. */
static NSData *data_to_sign(const char *algorithm) {
  NSArray *parts = [@(algorithm) componentsSeparatedByString:@":"]; // algid, sign, the kind of key, the scheme, and its hash
  return parts.count > 4 && [parts[3] hasPrefix:@"digest"] ? digest(parts[4]) : data_of(MESSAGE);
}

static NSData *sign(id key, const char *algorithm, NSData *data) {
  return CFBridgingRelease(SecKeyCreateSignature((__bridge SecKeyRef) key, (__bridge CFStringRef) @(algorithm), (__bridge CFDataRef) data, &error));
}

static BOOL verify(id key, const char *algorithm, NSData *data, NSData *signature) {
  return SecKeyVerifySignature((__bridge SecKeyRef) key, (__bridge CFStringRef) @(algorithm), (__bridge CFDataRef) data, (__bridge CFDataRef) signature, &error);
}

static BOOL is_supported(id key, SecKeyOperationType operation, const char *algorithm) {
  return SecKeyIsAlgorithmSupported((__bridge SecKeyRef) key, operation, (__bridge CFStringRef) @(algorithm));
}

API int newer_signatures() {
  @autoreleasepool {
    for (int i = 0; i < COUNT(signatures); i++) {
      const char *algorithm = signatures[i].algorithm;
      id private = find_key(signatures[i].key, YES), public = find_key(signatures[i].key, NO);
      NSData *data = data_to_sign(algorithm);
      CHECK(is_supported(private, kSecKeyOperationTypeSign, algorithm) && is_supported(public, kSecKeyOperationTypeVerify, algorithm) && !is_supported(public, kSecKeyOperationTypeSign, algorithm));
      if (!verify(public, algorithm, data, decoded(signatures[i].result))) {
        NSLog(@"%s of %s: %@", algorithm, signatures[i].key, failure());
        return __LINE__;
      }
      NSData *signature = sign(private, algorithm, data);
      CHECK(signature && verify(public, algorithm, data, signature));
      NSMutableData *other = [data mutableCopy];
      ((uint8_t *) other.mutableBytes)[0] ^= 1;
      CHECK(!verify(public, algorithm, other, signature) && [failure() hasPrefix:@"-67808 "]); // errSecVerifyFailed
    }

    id private = find_key("ec256", YES), public = find_key("ec256", NO);
    const char *algorithm = "algid:sign:RSA:message-PKCS1v15:SHA256";
    CHECK(!sign(private, algorithm, data_of(MESSAGE)) && [failure() isEqual:unsupported(algorithm, private)]);
    CHECK(!verify(public, algorithm, data_of(MESSAGE), data_of("x")) && [failure() isEqual:unsupported(algorithm, public)]);
    CHECK(!is_supported(private, kSecKeyOperationTypeSign, algorithm) && !is_supported(private, kSecKeyOperationTypeSign, "algid:none"));
    CHECK([ID(kSecKeyAlgorithmECDSASignatureMessageX962SHA256) isEqual:@"algid:sign:ECDSA:message-X962:SHA256"] && [ID(kSecKeyAlgorithmRSAEncryptionOAEPSHA256AESGCM) isEqual:@"algid:encrypt:RSA:OAEP:SHA256:AESGCM"]);
  }
  return 0;
}

static NSData *seal(id key, const char *algorithm, NSData *data) {
  return CFBridgingRelease(SecKeyCreateEncryptedData((__bridge SecKeyRef) key, (__bridge CFStringRef) @(algorithm), (__bridge CFDataRef) data, &error));
}

static NSData *unseal(id key, const char *algorithm, NSData *data) {
  return CFBridgingRelease(SecKeyCreateDecryptedData((__bridge SecKeyRef) key, (__bridge CFStringRef) @(algorithm), (__bridge CFDataRef) data, &error));
}

/** An encryption without a padding gives a whole block, which begins with zeros. */
static BOOL is_message(NSData *decrypted, NSData *message) {
  NSUInteger zeros = decrypted.length - message.length;
  return decrypted.length >= message.length && [[decrypted subdataWithRange:NSMakeRange(zeros, message.length)] isEqual:message] &&
      (!zeros || [[decrypted subdataWithRange:NSMakeRange(0, zeros)] isEqual:[NSMutableData dataWithLength:zeros]]);
}

API int newer_encryption() {
  @autoreleasepool {
    for (int i = 0; i < COUNT(ciphertexts); i++) {
      const char *algorithm = ciphertexts[i].algorithm;
      id private = find_key(ciphertexts[i].key, YES), public = find_key(ciphertexts[i].key, NO);
      BOOL raw = strstr(algorithm, "raw") != NULL, authenticated = strstr(algorithm, "AESGCM") != NULL;
      CHECK(is_supported(private, kSecKeyOperationTypeDecrypt, algorithm) && is_supported(public, kSecKeyOperationTypeEncrypt, algorithm) && !is_supported(private, kSecKeyOperationTypeEncrypt, algorithm));
      NSData *decrypted = unseal(private, algorithm, decoded(ciphertexts[i].result));
      if (!is_message(decrypted, data_of(MESSAGE)) || decrypted.length != strlen(MESSAGE) && !raw) {
        NSLog(@"%s of %s: %@ %@", algorithm, ciphertexts[i].key, decrypted, failure());
        return __LINE__;
      }
      for (NSUInteger length = raw ? 1 : 0; length <= (authenticated ? 1000 : 1); length = length * 999 + 1) {
        NSMutableData *data = [NSMutableData dataWithLength:length];
        memset(data.mutableBytes, 'x', length);
        CHECK(is_message(unseal(private, algorithm, seal(public, algorithm, data)), data));
      }
      if (authenticated) {
        NSMutableData *other = [seal(public, algorithm, data_of(MESSAGE)) mutableCopy];
        ((uint8_t *) other.mutableBytes)[other.length - 1] ^= 1;
        CHECK(!unseal(private, algorithm, other) && error);
        failure();
      }
    }
    id private = find_key("ec256", YES), public = find_key("ec256", NO);
    const char *algorithm = "algid:encrypt:ECIES:ECDH:KDFX963:SHA256:AESGCM";
    CHECK(!seal(private, algorithm, data_of(MESSAGE)) && [failure() isEqual:unsupported(algorithm, private)]);
    CHECK(!unseal(private, algorithm, [NSMutableData dataWithLength:100]) && [failure() isEqual:unsupported(algorithm, private)]); // no point
    CHECK(!seal(find_key("rsa2048", NO), "algid:encrypt:RSA:PKCS1", [NSMutableData dataWithLength:246]) && [failure() hasPrefix:@"-50 "] && public);
  }
  return 0;
}

static NSData *exchange(id key, const char *algorithm, id public, NSDictionary *parameters) {
  return CFBridgingRelease(SecKeyCopyKeyExchangeResult((__bridge SecKeyRef) key, (__bridge CFStringRef) @(algorithm), (__bridge SecKeyRef) public, (__bridge CFDictionaryRef) parameters, &error));
}

API int newer_exchanges() {
  @autoreleasepool {
    NSDictionary *parameters = @{ID(kSecKeyKeyExchangeParameterRequestedSize): @SHARED_SIZE, ID(kSecKeyKeyExchangeParameterSharedInfo): data_of(SHARED_INFO)};
    for (int i = 0; i < COUNT(exchanges); i++) {
      const char *algorithm = exchanges[i].algorithm;
      id private = find_key(exchanges[i].key, YES);
      for (int j = 0; j < COUNT(keys); j++) {
        if (!strcmp(keys[j].name, exchanges[i].key)) {
          CHECK([exchange(private, algorithm, make_key(decoded(keys[j].peer), EC, PUBLIC), parameters) isEqual:decoded(exchanges[i].result)]);
        }
      }
      CHECK(is_supported(private, kSecKeyOperationTypeKeyExchange, algorithm) && !is_supported(find_key(exchanges[i].key, NO), kSecKeyOperationTypeKeyExchange, algorithm));
    }

    id private = find_key("ec256", YES), public = find_key("ec256", NO);
    const char *plain = "algid:keyexchange:ECDH", *derived = "algid:keyexchange:ECDH:KDFX963:SHA256";
    CHECK(!exchange(private, plain, find_key("ec384", NO), @{}) && [failure() isEqual:@"-26275 ECpriv failed to compute shared secret (err -1)"]);
    CHECK(!exchange(private, plain, find_key("rsa2048", NO), @{}) && [failure() hasPrefix:@"-50 algid:keyexchange:ECDH: algorithm not supported by the key "]);
    CHECK(!exchange(private, plain, private, @{}) && [failure() isEqual:unsupported(plain, private)]);
    CHECK(!exchange(private, derived, public, @{}) && [failure() isEqual:@"-50 kSecKeyKeyExchangeParameterRequestedSize is missing"]);
    CHECK(exchange(private, derived, public, @{ID(kSecKeyKeyExchangeParameterRequestedSize): @16}).length == 16);
  }
  return 0;
}

/** What is told of a key that the Secure Enclave keeps to itself */
API int newer_enclave() {
  @autoreleasepool {
    id access = CFBridgingRelease(SecAccessControlCreateWithFlags(NULL, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlPrivateKeyUsage, NULL));
    NSMutableDictionary *parameters = [@{ID(kSecAttrKeyType): EC, ID(kSecAttrKeySizeInBits): @256, ID(kSecAttrTokenID): ID(kSecAttrTokenIDSecureEnclave),
      ID(kSecPrivateKeyAttrs): @{ID(kSecAttrIsPermanent): @NO, ID(kSecAttrAccessControl): access}} mutableCopy];
    id key = random_key(parameters);
    NSDictionary *attributes = attributes_of(key);
    CHECK([attributes[ID(kSecAttrTokenID)] isEqual:ID(kSecAttrTokenIDSecureEnclave)] && [attributes[ID(kSecAttrAccessControl)] isEqual:access] && !attributes[ID(kSecValueData)]);
    CHECK(!external(key) && [failure() isEqual:[NSString stringWithFormat:@"-4 export not implemented for key %@", key]] && external(public_key(key)).length == 65);
    CHECK(verify(public_key(key), "algid:sign:ECDSA:message-X962:SHA256", data_of(MESSAGE), sign(key, "algid:sign:ECDSA:message-X962:SHA256", data_of(MESSAGE))));
    parameters[ID(kSecAttrKeySizeInBits)] = @521;
    CHECK(!random_key(parameters) && [failure() isEqual:@"-50 Failed to generate keypair"]);
    parameters[ID(kSecAttrTokenID)] = @"unidbg";
    CHECK(!random_key(parameters) && [failure() isEqual:@"-25300 Failed to generate keypair"]);
  }
  return 0;
}

#pragma mark Errors and access controls

static NSString *message_of(OSStatus status) {
  return CFBridgingRelease(SecCopyErrorMessageString(status, NULL));
}

API int newer_errors() {
  @autoreleasepool {
    CHECK([message_of(errSecSuccess) isEqual:@"No error."] && [message_of(errSecItemNotFound) isEqual:@"The specified item could not be found in the keychain."]);
    CHECK([message_of(errSecParam) isEqual:@"One or more parameters passed to a function were not valid."] && [message_of(errSSLXCertChainInvalid) isEqual:@"invalid certificate chain"]);
    CHECK([message_of(-99999) isEqual:@"OSStatus -99999"]);
  }
  return 0;
}

static id access_control(id protection, SecAccessControlCreateFlags flags) {
  return CFBridgingRelease(SecAccessControlCreateWithFlags(NULL, (__bridge CFTypeRef) protection, flags, &error));
}

API int newer_access_controls() {
  @autoreleasepool {
    id unlocked = ID(kSecAttrAccessibleWhenUnlocked), present = access_control(unlocked, kSecAccessControlUserPresence);
    CHECK(present && CFGetTypeID((__bridge CFTypeRef) present) == SecAccessControlGetTypeID());
    CHECK([present isEqual:access_control(unlocked, kSecAccessControlUserPresence)] && ![present isEqual:access_control(unlocked, 0)] && ![present isEqual:access_control(ID(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly), kSecAccessControlUserPresence)]);
    CHECK(access_control(unlocked, kSecAccessControlBiometryAny | kSecAccessControlOr | kSecAccessControlDevicePasscode) && access_control(unlocked, kSecAccessControlApplicationPassword));
    CHECK(!access_control(@"xx", 0) && [failure() isEqual:@"-50 SecAccessControl: invalid protection: xx"]);
    CHECK(!access_control(unlocked, kSecAccessControlOr | kSecAccessControlAnd) && [failure() isEqual:@"-50 only one logical operation can be set"]);
    CHECK(!access_control(unlocked, kSecAccessControlBiometryAny | kSecAccessControlBiometryCurrentSet) && [failure() isEqual:@"-50 only one bio constraint can be set"]);
    CHECK(!access_control(unlocked, kSecAccessControlUserPresence | kSecAccessControlDevicePasscode) && [failure() hasPrefix:@"-50 kSecAccessControlUserPresence can be combined only with "]);
  }
  return 0;
}

#pragma mark Certificates

static id certificate_of(const char *name) {
  for (int i = 0; i < COUNT(certificates); i++) {
    if (!strcmp(certificates[i].name, name)) {
      return CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef) decoded(certificates[i].base64)));
    }
  }
  return nil;
}

#define COMMON_NAME "\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f" "www.unidbg.test"

API int newer_certificates() {
  @autoreleasepool {
    SecCertificateRef leaf = (__bridge SecCertificateRef) certificate_of("leaf"), nameless = (__bridge SecCertificateRef) certificate_of("no_subject");
    CFStringRef name = NULL;
    CFArrayRef addresses = NULL;
    CHECK(SecCertificateCopyCommonName(leaf, &name) == errSecSuccess && [CFBridgingRelease(name) isEqual:@"www.unidbg.test"] && SecCertificateCopyCommonName(nameless, &name) == -26276);
    CHECK(SecCertificateCopyEmailAddresses(leaf, &addresses) == errSecSuccess && [CFBridgingRelease(addresses) isEqual:@[]]);
    NSData *subject = CFBridgingRelease(SecCertificateCopyNormalizedSubjectSequence(leaf)), *issuer = CFBridgingRelease(SecCertificateCopyNormalizedIssuerSequence(leaf));
    CHECK(subject.length == 45 && [[subject subdataWithRange:NSMakeRange(19, 26)] isEqual:data_of(COMMON_NAME)]);
    CHECK([issuer isEqual:CFBridgingRelease(SecCertificateCopyNormalizedSubjectSequence((__bridge SecCertificateRef) certificate_of("middle")))]);
    CHECK([CFBridgingRelease(SecCertificateCopyNormalizedSubjectSequence(nameless)) isEqual:[NSData dataWithBytes:"\x30\x00" length:2]]);

    SecCertificateRef other = (__bridge SecCertificateRef) CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef) decoded(CERTIFICATE)));
    CHECK(SecCertificateCopyCommonName(other, &name) == errSecSuccess && [CFBridgingRelease(name) isEqual:@"last"]);
    CHECK(SecCertificateCopyEmailAddresses(other, &addresses) == errSecSuccess && [CFBridgingRelease(addresses) isEqual:@[@"one@unidbg.test", @"two@unidbg.test"]]);
    CHECK([CFBridgingRelease(SecCertificateCopySerialNumberData(other, NULL)) isEqual:[NSData dataWithBytes:"\x00\x80\x00\x00\x00\x01" length:6]]);
    CHECK([external(CFBridgingRelease(SecCertificateCopyKey(other))) isEqual:decoded(keys[3].public)]);
    if (@available(macOS 15, *)) {
      CHECK([CFBridgingRelease(SecCertificateCopyNotValidBeforeDate(other)) timeIntervalSince1970] == 1767225600 && [CFBridgingRelease(SecCertificateCopyNotValidAfterDate(other)) timeIntervalSince1970] == 4102444800);
    }
  }
  return 0;
}

#pragma mark Trust

static id make_chain(NSArray<NSData *> *encoded, BOOL has_root) {
  SecTrustRef trust = NULL;
  NSMutableArray *chain = [NSMutableArray array];
  for (NSData *data in encoded) {
    [chain addObject:CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef) data))];
  }
  SecTrustCreateWithCertificates((__bridge CFArrayRef) chain, (__bridge CFTypeRef) CFBridgingRelease(SecPolicyCreateSSL(true, CFSTR("www.unidbg.test"))), &trust);
  if (has_root) {
    SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef) @[certificate_of("root")]);
  }
  return CFBridgingRelease(trust);
}

static id make_trust(NSArray<NSString *> *names, BOOL has_root) {
  NSMutableArray *encoded = [NSMutableArray array];
  for (NSString *name in names) {
    [encoded addObject:CFBridgingRelease(SecCertificateCopyData((__bridge SecCertificateRef) certificate_of(name.UTF8String)))];
  }
  return make_chain(encoded, has_root);
}

/** @return what is said of a trust, and what it comes from */
static NSString *evaluate_trust(id trust) {
  if (SecTrustEvaluateWithError((__bridge SecTrustRef) trust, &error)) {
    return error ? @"trusted with an error" : @"trusted";
  }
  NSError *last = CFBridgingRelease(error), *underlying = last.userInfo[NSUnderlyingErrorKey];
  error = NULL;
  return [NSString stringWithFormat:@"%ld %@ / %ld %@", (long) last.code, last.localizedDescription, (long) underlying.code, underlying.localizedDescription];
}

static NSString *evaluate(NSArray *names, BOOL has_root) {
  return evaluate_trust(make_trust(names, has_root));
}

API int newer_trust() {
  @autoreleasepool {
    CHECK([evaluate(@[@"leaf", @"middle"], YES) isEqual:@"trusted"]);
    CHECK([evaluate(@[@"leaf", @"middle"], NO) isEqual:@"-25318 “unidbg intermediate” certificate is not trusted / -25318 Certificate 1 “unidbg intermediate” has errors: Unable to build chain to root (possible missing intermediate);"]);
    CHECK([evaluate(@[@"self"], NO) isEqual:@"-67843 “www.unidbg.test” certificate is not trusted / -67843 Certificate 0 “www.unidbg.test” has errors: Root is not trusted;"]);
    CHECK([evaluate(@[@"expired", @"middle"], YES) isEqual:@"-67818 “www.unidbg.test” certificate is expired / -67818 Certificate 0 “www.unidbg.test” has errors: Certificate is not temporally valid;"]);
    CHECK([evaluate(@[@"other_name", @"middle"], YES) isEqual:@"-67602 “www.unidbg.test” certificate name does not match input / -67602 Certificate 0 “www.unidbg.test” has errors: SSL hostname does not match name(s) in certificate;"]);
    CHECK([evaluate(@[@"client", @"middle"], YES) isEqual:@"-67609 “www.unidbg.test” certificate is not permitted for this usage / -67609 Certificate 0 “www.unidbg.test” has errors: Extended key usage does not match certificate usage;"]);
    CHECK([evaluate(@[@"critical", @"middle"], YES) isEqual:@"-67603 “www.unidbg.test” certificate is not standards compliant / -67603 Certificate 0 “www.unidbg.test” has errors: Found unknown critical extensions;"]);
    CHECK([evaluate(@[@"below_no_ca", @"no_ca"], YES) isEqual:@"-67604 “unidbg no ca” certificate is not standards compliant / -67604 Certificate 1 “unidbg no ca” has errors: Basic constraints are required but missing;"]);
    CHECK([evaluate(@[@"deep", @"below_short", @"short"], YES) isEqual:@"-67611 “unidbg below short” certificate is not standards compliant / -67611 Certificate 1 “unidbg below short” has errors: Chain exceeded constrained path length;"]);
    CHECK([evaluate(@[@"below_no_sign", @"no_sign"], YES) hasPrefix:@"-67608 “unidbg no sign” certificate is not permitted for this usage / "]);
    CHECK([evaluate(@[@"other_id", @"with_id"], YES) hasPrefix:@"-67610 “www.unidbg.test” certificate is not standards compliant / "]);
    CHECK([evaluate(@[@"no_subject", @"middle"], YES) isEqual:@"trusted"]);
    CHECK([evaluate(@[@"below_old", @"old"], YES) hasPrefix:@"-67818 “unidbg old” certificate is expired / "]);
    CHECK([evaluate(@[@"expired"], NO) hasPrefix:@"-25318 “www.unidbg.test” certificate is not trusted / "]); // the one that counts more
    CHECK(!SecTrustEvaluateWithError((__bridge SecTrustRef) make_trust(@[@"self"], NO), NULL));

    // More than one thing is wrong, and one that is for the leaf and for the root is only told once
    id past = make_trust(@[@"self"], NO);
    SecTrustSetVerifyDate((__bridge SecTrustRef) past, (__bridge CFDateRef) [NSDate dateWithTimeIntervalSince1970:1000000000]);
    CHECK([evaluate_trust(past) hasPrefix:@"-67843 “www.unidbg.test” certificate is not trusted / -67843 Certificate 0 “www.unidbg.test” has errors: "]);
    CHECK([[evaluate_trust(past) componentsSeparatedByString:@"Certificate is not temporally valid"] count] == 2);
    id wrong = make_chain(@[decoded(no_issuer[0]), decoded(no_issuer[1]), decoded(no_issuer[2])], NO);
    CHECK([evaluate_trust(wrong) isEqual:@"-67605 “no issuer” certificate is not standards compliant / -67605 Certificate 1 “no issuer” has errors: Non-CA certificate used as a CA;Certificate 2 “root” has errors: Root is not trusted;"]);

    SecTrustRef trust = (__bridge SecTrustRef) make_trust(@[@"leaf", @"middle"], YES);
    CHECK([CFBridgingRelease(SecTrustCopyCertificateChain(trust)) isEqual:@[certificate_of("leaf"), certificate_of("middle"), certificate_of("root")]]);
    CHECK([external(CFBridgingRelease(SecTrustCopyKey(trust))) isEqual:external(CFBridgingRelease(SecCertificateCopyKey((__bridge SecCertificateRef) certificate_of("leaf"))))]);
    CHECK(SecTrustSetSignedCertificateTimestamps(trust, (__bridge CFArrayRef) @[]) == errSecSuccess);

    dispatch_queue_t queue = dispatch_queue_create("test", DISPATCH_QUEUE_SERIAL);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block long first = -1, second = -1;
    dispatch_async(queue, ^{
      SecTrustEvaluateAsyncWithError(trust, queue, ^(SecTrustRef evaluated, bool trusted, CFErrorRef problem) {
        first = trusted && evaluated == trust && !problem ? 0 : 1;
      });
      SecTrustEvaluateAsyncWithError((__bridge SecTrustRef) make_trust(@[@"self"], NO), queue, ^(SecTrustRef evaluated, bool trusted, CFErrorRef problem) {
        second = trusted ? 1 : CFErrorGetCode(problem);
        dispatch_semaphore_signal(done);
      });
    });
    CHECK(!dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) && first == 0 && second == -67843);
  }
  return 0;
}

#pragma mark Keychain

static NSMutableDictionary *password(NSString *account, NSDictionary *more) {
  NSMutableDictionary *query = [@{ID(kSecClass): ID(kSecClassGenericPassword), ID(kSecAttrService): @"newer", ID(kSecAttrAccount): account} mutableCopy];
  [query addEntriesFromDictionary:more];
  return query;
}

static id result; // of the last copy

static OSStatus add(NSString *account, NSDictionary *more) {
  NSMutableDictionary *item = password(account, more);
  item[ID(kSecValueData)] = data_of("secret");
  return SecItemAdd((__bridge CFDictionaryRef) item, NULL);
}

static OSStatus copy(NSDictionary *query) {
  CFTypeRef value = NULL;
  OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef) query, &value);
  result = CFBridgingRelease(value);
  return status;
}

static OSStatus update(NSDictionary *query, NSDictionary *changes) {
  return SecItemUpdate((__bridge CFDictionaryRef) query, (__bridge CFDictionaryRef) changes);
}

static void clear() {
  for (id class in @[ID(kSecClassGenericPassword), ID(kSecClassKey)]) {
    SecItemDelete((__bridge CFDictionaryRef) @{ID(kSecClass): class});
  }
}

#define ATTRIBUTES ID(kSecReturnAttributes): @YES
#define USE_UI(value) ID(kSecUseAuthenticationUI): ID(value)

API int newer_items() {
  @autoreleasepool {
    clear();
    id protection = ID(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly), locked = access_control(protection, kSecAccessControlUserPresence), open = access_control(protection, 0);
    CHECK(add(@"locked", @{ID(kSecAttrAccessControl): locked}) == errSecSuccess && add(@"open", @{ID(kSecAttrAccessControl): open}) == errSecSuccess && add(@"plain", @{ID(kSecAttrAccessible): protection}) == errSecSuccess);
    CHECK(add(@"x", @{ID(kSecAttrAccessControl): locked, ID(kSecAttrAccessible): protection}) == errSecParam && add(@"x", @{ID(kSecAttrAccessControl): locked, ID(kSecAttrSynchronizable): @YES}) == errSecParam);
    CHECK(copy(password(@"locked", @{ATTRIBUTES, ID(kSecReturnData): @YES, ID(kSecUseOperationPrompt): @"why", ID(kSecUseDataProtectionKeychain): @YES})) == errSecSuccess && [result[ID(kSecValueData)] isEqual:data_of("secret")]);
    CHECK([result[ID(kSecAttrAccessControl)] isEqual:locked] && [result[ID(kSecAttrAccessible)] isEqual:protection]);
    CHECK(copy(password(@"plain", @{ATTRIBUTES})) == errSecSuccess && !result[ID(kSecAttrAccessControl)] && [result[ID(kSecAttrAccessible)] isEqual:protection]);

    // Whether the user may be asked
    LAContext *context = [LAContext new];
    NSDictionary *all = @{ID(kSecClass): ID(kSecClassGenericPassword), ID(kSecMatchLimit): ID(kSecMatchLimitAll), ATTRIBUTES, USE_UI(kSecUseAuthenticationUISkip)};
    CHECK(copy(password(@"locked", @{ID(kSecUseAuthenticationContext): context})) == errSecSuccess && copy(password(@"locked", @{USE_UI(kSecUseAuthenticationUIAllow)})) == errSecSuccess);
    CHECK(copy(password(@"locked", @{USE_UI(kSecUseAuthenticationUIFail)})) == errSecInteractionNotAllowed && copy(password(@"open", @{USE_UI(kSecUseAuthenticationUIFail)})) == errSecSuccess);
    CHECK(copy(password(@"locked", @{USE_UI(kSecUseAuthenticationUISkip)})) == errSecItemNotFound && copy(all) == errSecSuccess && [[result valueForKey:ID(kSecAttrAccount)] isEqual:@[@"open", @"plain"]]);
    CHECK(copy(password(@"locked", @{ID(kSecUseNoAuthenticationUI): @YES})) == errSecInteractionNotAllowed);
    context.interactionNotAllowed = YES;
    CHECK(copy(password(@"locked", @{ID(kSecUseAuthenticationContext): context})) == errSecInteractionNotAllowed && copy(password(@"open", @{ID(kSecUseAuthenticationContext): context})) == errSecSuccess);

    // An update of one gives it another protection, and it can always be deleted
    CHECK(update(password(@"locked", @{USE_UI(kSecUseAuthenticationUIFail)}), @{ID(kSecValueData): data_of("x")}) == errSecInteractionNotAllowed && update(password(@"locked", @{USE_UI(kSecUseAuthenticationUISkip)}), @{}) == errSecParam);
    CHECK(update(password(@"plain", @{}), @{ID(kSecAttrAccessControl): locked}) == errSecSuccess && copy(password(@"plain", @{ATTRIBUTES})) == errSecSuccess && [result[ID(kSecAttrAccessControl)] isEqual:locked]);
    CHECK(update(password(@"plain", @{}), @{ID(kSecAttrAccessible): ID(kSecAttrAccessibleWhenUnlocked)}) == errSecSuccess && copy(password(@"plain", @{ATTRIBUTES, USE_UI(kSecUseAuthenticationUIFail)})) == errSecSuccess && !result[ID(kSecAttrAccessControl)]);
    CHECK(SecItemDelete((__bridge CFDictionaryRef) password(@"locked", @{USE_UI(kSecUseAuthenticationUIFail)})) == errSecSuccess);

    // A key of the Secure Enclave is still one when it comes out of the keychain
    NSData *tag = data_of("test.unidbg");
    id access = access_control(ID(kSecAttrAccessibleWhenUnlockedThisDeviceOnly), kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryAny);
    id key = random_key(@{ID(kSecAttrKeyType): EC, ID(kSecAttrTokenID): ID(kSecAttrTokenIDSecureEnclave), ID(kSecPrivateKeyAttrs): @{ID(kSecAttrIsPermanent): @YES, ID(kSecAttrApplicationTag): tag, ID(kSecAttrAccessControl): access}});
    CHECK(copy(@{ID(kSecClass): ID(kSecClassKey), ID(kSecAttrApplicationTag): tag, ID(kSecAttrTokenID): ID(kSecAttrTokenIDSecureEnclave), ID(kSecReturnRef): @YES}) == errSecSuccess && !external(result));
    CHECK(verify(public_key(key), "algid:sign:ECDSA:message-X962:SHA256", data_of(MESSAGE), sign(result, "algid:sign:ECDSA:message-X962:SHA256", data_of(MESSAGE))));
  }
  return 0;
}

// For another process with the same files
API int newer_kept() {
  @autoreleasepool {
    CHECK(copy(@{ID(kSecClass): ID(kSecClassKey), ID(kSecAttrApplicationTag): data_of("test.unidbg"), ID(kSecReturnRef): @YES}) == errSecSuccess && !external(result) && [failure() hasPrefix:@"-4 "]);
    CHECK([attributes_of(result)[ID(kSecAttrAccessControl)] isEqual:access_control(ID(kSecAttrAccessibleWhenUnlockedThisDeviceOnly), kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryAny)]);
    CHECK(copy(password(@"open", @{ATTRIBUTES})) == errSecSuccess && [result[ID(kSecAttrAccessControl)] isEqual:access_control(ID(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly), 0)]);
    clear();
  }
  return 0;
}

API int newer_context() {
  @autoreleasepool {
    LAContext *context = [LAContext new];
    CHECK([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:NULL] && context.biometryType == LABiometryTypeTouchID);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSInteger first = 1, second = 1;
    [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:@"why" reply:^(BOOL success, NSError *problem) {
      first = success ? problem.code : 1;
      dispatch_semaphore_signal(done);
    }];
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    context.interactionNotAllowed = YES;
    [context evaluateAccessControl:(__bridge SecAccessControlRef) access_control(ID(kSecAttrAccessibleWhenUnlocked), 0) operation:LAAccessControlOperationUseItem localizedReason:@"why" reply:^(BOOL success, NSError *problem) {
      second = success ? 1 : [problem.domain isEqual:LAErrorDomain] ? problem.code : 1;
      dispatch_semaphore_signal(done);
    }];
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    CHECK(first == 0 && second == LAErrorNotInteractive);
    CHECK([context setCredential:data_of("x") type:LACredentialTypeApplicationPassword] && [context isCredentialSet:LACredentialTypeApplicationPassword] && [context setCredential:nil type:LACredentialTypeApplicationPassword] && ![context isCredentialSet:LACredentialTypeApplicationPassword]);
  }
  return 0;
}
