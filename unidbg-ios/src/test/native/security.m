#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import "certificates.h"

// The keychain and the evaluation of certificates, which Security leaves to securityd. Everything here is so on an iPhone 5s
// with iOS 7.1.2, for a program that is signed with a keychain access group, but for what is told of it.

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define ID(value) ((__bridge id) (value))
#define PASSWORD ID(kSecClassGenericPassword)

typedef NSDictionary *Query;

static NSData *data_of(const char *text) {
  return [NSData dataWithBytes:text length:strlen(text)];
}

static Query with(Query query, Query more) {
  NSMutableDictionary *all = [NSMutableDictionary dictionaryWithDictionary:query];
  [all addEntriesFromDictionary:more];
  return all;
}

static Query password(NSString *account) {
  return @{ID(kSecClass): PASSWORD, ID(kSecAttrService): @"unidbg", ID(kSecAttrAccount): account};
}

static id result; // of the last call

static OSStatus add(Query query) {
  CFTypeRef value = NULL;
  OSStatus status = SecItemAdd((__bridge CFDictionaryRef) query, &value);
  result = CFBridgingRelease(value);
  return status;
}

static OSStatus copy(Query query) {
  CFTypeRef value = NULL;
  OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef) query, &value);
  result = CFBridgingRelease(value);
  return status;
}

static OSStatus update(Query query, Query changes) {
  return SecItemUpdate((__bridge CFDictionaryRef) query, (__bridge CFDictionaryRef) changes);
}

static OSStatus delete(Query query) {
  return SecItemDelete((__bridge CFDictionaryRef) query);
}

static void clear() {
  for (id class in @[PASSWORD, ID(kSecClassInternetPassword), ID(kSecClassKey), ID(kSecClassCertificate)]) {
    delete(@{ID(kSecClass): class, ID(kSecAttrSynchronizable): ID(kSecAttrSynchronizableAny)});
  }
}

#define GET_DATA @{ID(kSecReturnData): @YES}
#define GET_ATTRIBUTES @{ID(kSecReturnAttributes): @YES}
#define GET_REFERENCE @{ID(kSecReturnPersistentRef): @YES}
#define ALL @{ID(kSecMatchLimit): ID(kSecMatchLimitAll)}

API int security_items() {
  @autoreleasepool {
    clear();
    Query first = password(@"first"), second = password(@"second"), all = @{ID(kSecClass): PASSWORD};
    CHECK(copy(first) == errSecItemNotFound);
    CHECK(add(with(first, @{ID(kSecValueData): data_of("secret"), ID(kSecAttrLabel): @"label"})) == errSecSuccess && !result);
    CHECK(add(with(first, @{ID(kSecValueData): data_of("other")})) == errSecDuplicateItem);
    CHECK(copy(first) == errSecSuccess && !result);
    CHECK(copy(with(first, GET_DATA)) == errSecSuccess && [result isEqual:data_of("secret")]);

    CHECK(copy(with(first, GET_ATTRIBUTES)) == errSecSuccess && [result count] == 9);
    CHECK([result[ID(kSecAttrAccount)] isEqual:@"first"] && [result[ID(kSecAttrService)] isEqual:@"unidbg"] && [result[ID(kSecAttrLabel)] isEqual:@"label"]);
    CHECK([result[ID(kSecAttrAccessible)] isEqual:ID(kSecAttrAccessibleWhenUnlocked)] && [result[ID(kSecAttrSynchronizable)] isEqual:@0]);
    CHECK(fabs([result[ID(kSecAttrCreationDate)] timeIntervalSinceNow]) < 60 && [result[ID(kSecAttrCreationDate)] isEqual:result[ID(kSecAttrModificationDate)]]);
    NSString *group = result[ID(kSecAttrAccessGroup)];
    CHECK(group.length > 0);
    CHECK(copy(with(first, with(GET_DATA, GET_ATTRIBUTES))) == errSecSuccess && [result count] == 10 && [result[ID(kSecValueData)] isEqual:data_of("secret")]);
    CHECK(copy(with(first, @{ID(kSecAttrAccessGroup): group})) == errSecSuccess);
    CHECK(copy(with(first, @{ID(kSecAttrAccessGroup): @"unidbg.other"})) == errSecItemNotFound);
    CHECK(add(with(second, @{ID(kSecAttrAccessGroup): @"unidbg.other"})) == -25243);

    // What the new item is told of
    CHECK(add(with(second, with(GET_ATTRIBUTES, GET_REFERENCE))) == errSecSuccess && [result[@"sha1"] length] == 20 && !result[@"tomb"] && [result[ID(kSecValuePersistentRef)] length] == 12);
    CHECK(copy(with(second, GET_DATA)) == errSecSuccess && [result isEqual:NSData.data]);
    CHECK(add(with(password(@"third"), with(GET_DATA, @{ID(kSecValueData): data_of("3")}))) == errSecSuccess && [result isEqual:data_of("3")]);

    // More than one
    CHECK(copy(with(all, with(ALL, GET_ATTRIBUTES))) == errSecSuccess && [[result valueForKey:ID(kSecAttrAccount)] isEqual:@[@"first", @"second", @"third"]]);
    CHECK(copy(with(all, with(GET_DATA, @{ID(kSecMatchLimit): @2}))) == errSecSuccess && [result isEqual:@[data_of("secret"), NSData.data]]);
    CHECK(copy(with(all, with(GET_DATA, @{ID(kSecMatchLimit): @1}))) == errSecSuccess && [result isEqual:data_of("secret")]);
    CHECK(copy(with(all, @{ID(kSecMatchLimit): @0})) == errSecItemNotFound);

    CHECK(delete(password(@"none")) == errSecItemNotFound && delete(with(first, ALL)) == errSecParam);
    CHECK(delete(first) == errSecSuccess && copy(first) == errSecItemNotFound && copy(second) == errSecSuccess);
    CHECK(delete(@{ID(kSecClass): PASSWORD, ID(kSecAttrService): @"unidbg"}) == errSecSuccess && copy(all) == errSecItemNotFound);
  }
  return 0;
}

API int security_references() {
  @autoreleasepool {
    clear();
    NSMutableArray *references = [NSMutableArray array];
    for (NSString *account in @[@"a", @"b", @"c"]) {
      CHECK(add(with(password(account), with(GET_REFERENCE, @{ID(kSecValueData): data_of(account.UTF8String)}))) == errSecSuccess);
      [references addObject:result];
    }
    CHECK([[references[0] subdataWithRange:NSMakeRange(0, 4)] isEqual:data_of("genp")]);
    CHECK(copy(with(password(@"b"), GET_REFERENCE)) == errSecSuccess && [result isEqual:references[1]]);
    Query second = @{ID(kSecValuePersistentRef): references[1]};
    CHECK(copy(with(second, GET_DATA)) == errSecSuccess && [result isEqual:data_of("b")]);
    CHECK(copy(with(second, @{ID(kSecClass): PASSWORD})) == errSecSuccess && copy(with(second, @{ID(kSecClass): ID(kSecClassKey)})) == errSecParam);
    CHECK(copy(with(second, @{ID(kSecAttrAccount): @"b"})) == errSecParam);
    CHECK(copy(@{ID(kSecClass): PASSWORD, ID(kSecMatchItemList): @[references[2]], ID(kSecReturnData): @YES}) == errSecSuccess && [result isEqual:data_of("a")]); // it does not matter
    CHECK(update(second, @{ID(kSecAttrComment): @"text"}) == errSecSuccess);
    CHECK(copy(with(password(@"b"), GET_ATTRIBUTES)) == errSecSuccess && [result[ID(kSecAttrComment)] isEqual:@"text"]);
    CHECK(delete(second) == errSecSuccess && copy(second) == errSecItemNotFound);
    CHECK(copy(with(@{ID(kSecClass): PASSWORD}, with(ALL, GET_REFERENCE))) == errSecSuccess && [result isEqual:@[references[0], references[2]]]);
    clear();
  }
  return 0;
}

API int security_updates() {
  @autoreleasepool {
    clear();
    Query first = password(@"first"), service = @{ID(kSecClass): PASSWORD, ID(kSecAttrService): @"unidbg"};
    CHECK(update(first, @{ID(kSecValueData): data_of("new")}) == errSecItemNotFound);
    CHECK(add(with(first, @{ID(kSecValueData): data_of("old")})) == errSecSuccess && add(password(@"second")) == errSecSuccess);
    CHECK(update(first, @{ID(kSecValueData): data_of("new"), ID(kSecAttrLabel): @"label"}) == errSecSuccess);
    CHECK(copy(with(first, with(GET_DATA, GET_ATTRIBUTES))) == errSecSuccess && [result[ID(kSecValueData)] isEqual:data_of("new")] && [result[ID(kSecAttrLabel)] isEqual:@"label"]);
    CHECK([result[ID(kSecAttrModificationDate)] compare:result[ID(kSecAttrCreationDate)]] == NSOrderedDescending);

    // Each that matches, or none of them
    CHECK(update(service, @{ID(kSecAttrDescription): @"text"}) == errSecSuccess);
    CHECK(copy(with(service, with(ALL, GET_ATTRIBUTES))) == errSecSuccess && [[result valueForKey:ID(kSecAttrDescription)] isEqual:@[@"text", @"text"]]);
    CHECK(update(service, @{ID(kSecAttrAccount): @"same"}) == errSecDuplicateItem && update(first, @{ID(kSecAttrAccount): @"second"}) == errSecDuplicateItem);
    CHECK(copy(first) == errSecSuccess && update(first, @{ID(kSecAttrAccount): @"other"}) == errSecSuccess && copy(first) == errSecItemNotFound);

    Query other = password(@"other");
    CHECK(update(other, @{}) == errSecSuccess && update(with(other, GET_DATA), @{}) == errSecParam && update(with(other, ALL), @{}) == errSecParam);
    CHECK(update(other, @{ID(kSecClass): PASSWORD}) == errSecParam && update(other, @{@"unidbg": @1}) == errSecParam);
    CHECK(update(other, @{ID(kSecAttrAccessGroup): @"unidbg.other"}) == -25243);
    clear();
  }
  return 0;
}

API int security_queries() {
  @autoreleasepool {
    clear();
    CHECK(copy(@{ID(kSecAttrAccount): @"x"}) == errSecParam && add(@{ID(kSecAttrAccount): @"x"}) == errSecParam && delete(@{}) == errSecParam);
    CHECK(copy(@{ID(kSecClass): @"none"}) == errSecParam && copy(@{ID(kSecClass): PASSWORD, @"unidbg": @"x"}) == errSecParam);
    CHECK(add(with(password(@"x"), @{ID(kSecValueData): @"text"})) == errSecParam && add(with(password(@"x"), @{ID(kSecAttrAccessible): @"xx"})) == errSecParam);
    CHECK(copy(@{ID(kSecClass): PASSWORD, ID(kSecMatchLimit): @"x"}) == errSecParam && copy(@{ID(kSecClass): PASSWORD, ID(kSecReturnData): @"x"}) == errSecParam);
    CHECK(copy(@{ID(kSecClass): ID(kSecClassIdentity)}) == errSecItemNotFound);
    Query matched = with(password(@"x"), @{ID(kSecMatchCaseInsensitive): @YES});
    CHECK(add(matched) == errSecSuccess && copy(password(@"x")) == errSecItemNotFound && delete(matched) == errSecParam); // it is not added

    // An item without any attributes has some all the same, and there is only one of it
    CHECK(add(@{ID(kSecClass): PASSWORD}) == errSecSuccess && add(@{ID(kSecClass): PASSWORD}) == errSecDuplicateItem);
    CHECK(copy(with(@{ID(kSecClass): PASSWORD}, GET_ATTRIBUTES)) == errSecSuccess && [result[ID(kSecAttrAccount)] isEqual:@""] && [result[ID(kSecAttrService)] isEqual:@""]);
    clear();

    // Text finds the same data, but not a number, and is one where there has to be one
    CHECK(add(with(password(@"x"), @{ID(kSecAttrAccount): data_of("data")})) == errSecSuccess && copy(password(@"data")) == errSecSuccess);
    CHECK(add(with(password(@"x"), @{ID(kSecAttrAccount): @5})) == errSecSuccess && copy(password(@"5")) == errSecItemNotFound);
    CHECK(add(with(password(@"n"), with(GET_ATTRIBUTES, @{ID(kSecAttrCreator): @"12"}))) == errSecSuccess && [result[ID(kSecAttrCreator)] isEqual:@12]);
    CHECK(copy(with(password(@"N"), @{ID(kSecMatchCaseInsensitive): @YES})) == errSecItemNotFound);

    // One that is to be on all devices of the user is found only when that is asked for
    Query everywhere = with(password(@"s"), @{ID(kSecAttrSynchronizable): @YES});
    CHECK(add(everywhere) == errSecSuccess && copy(password(@"s")) == errSecItemNotFound && copy(everywhere) == errSecSuccess && add(password(@"s")) == errSecSuccess);
    CHECK(copy(with(password(@"s"), with(ALL, with(GET_ATTRIBUTES, @{ID(kSecAttrSynchronizable): ID(kSecAttrSynchronizableAny)})))) == errSecSuccess && [result count] == 2);
    clear();
  }
  return 0;
}

API int security_classes() {
  @autoreleasepool {
    clear();
    Query server = @{ID(kSecClass): ID(kSecClassInternetPassword), ID(kSecAttrServer): @"unidbg.test"};
    CHECK(add(with(server, @{ID(kSecAttrPort): @443, ID(kSecAttrProtocol): ID(kSecAttrProtocolHTTPS), ID(kSecValueData): data_of("secret")})) == errSecSuccess);
    CHECK(add(with(server, @{ID(kSecAttrPort): @80})) == errSecSuccess && copy(with(server, @{ID(kSecAttrPort): @443, ID(kSecReturnData): @YES})) == errSecSuccess && [result isEqual:data_of("secret")]);

    SecCertificateRef certificate = SecCertificateCreateWithData(NULL, (__bridge CFDataRef) [[NSData alloc] initWithBase64EncodedString:@(certificates[0].base64) options:0]);
    CHECK(add(@{ID(kSecValueRef): ID(certificate)}) == errSecSuccess && add(@{ID(kSecValueRef): ID(certificate)}) == errSecDuplicateItem);
    CHECK(copy(@{ID(kSecClass): ID(kSecClassCertificate), ID(kSecReturnRef): @YES}) == errSecSuccess && CFEqual((__bridge CFTypeRef) result, certificate));

    SecKeyRef public, private;
    NSData *tag = data_of("test.unidbg");
    CHECK(SecKeyGeneratePair((__bridge CFDictionaryRef) @{ID(kSecAttrKeyType): ID(kSecAttrKeyTypeRSA), ID(kSecAttrKeySizeInBits): @512,
      ID(kSecPrivateKeyAttrs): @{ID(kSecAttrIsPermanent): @YES, ID(kSecAttrApplicationTag): tag}}, &public, &private) == errSecSuccess);
    CHECK(copy(@{ID(kSecClass): ID(kSecClassKey), ID(kSecAttrApplicationTag): tag, ID(kSecReturnRef): @YES}) == errSecSuccess);
    uint8_t text[] = "text", encrypted[64], decrypted[64];
    size_t size = sizeof(encrypted), length = sizeof(decrypted);
    CHECK(SecKeyEncrypt(public, kSecPaddingPKCS1, text, sizeof(text), encrypted, &size) == errSecSuccess);
    CHECK(SecKeyDecrypt((__bridge SecKeyRef) result, kSecPaddingPKCS1, encrypted, size, decrypted, &length) == errSecSuccess && length == sizeof(text) && !memcmp(decrypted, text, length));
    clear();
  }
  return 0;
}

// For another process with the same files
API int security_keep() {
  @autoreleasepool {
    clear();
    CHECK(add(with(password(@"kept"), @{ID(kSecValueData): data_of("secret"), ID(kSecAttrGeneric): data_of("generic")})) == errSecSuccess);
  }
  return 0;
}

API int security_kept() {
  @autoreleasepool {
    CHECK(copy(with(password(@"kept"), with(GET_DATA, GET_ATTRIBUTES))) == errSecSuccess && [result[ID(kSecValueData)] isEqual:data_of("secret")] && [result[ID(kSecAttrGeneric)] isEqual:data_of("generic")]);
    CHECK(fabs([result[ID(kSecAttrCreationDate)] timeIntervalSinceNow]) < 60);
    clear();
  }
  return 0;
}

// Certificates by their names in certificates.h, separated by spaces
static NSArray *certificates_of(NSString *names) {
  NSMutableArray *found = [NSMutableArray array];
  for (NSString *name in names.length ? [names componentsSeparatedByString:@" "] : @[]) {
    for (int i = 0; i < sizeof(certificates) / sizeof(certificates[0]); i++) {
      if ([name isEqual:@(certificates[i].name)]) {
        [found addObject:CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef) [[NSData alloc] initWithBase64EncodedString:@(certificates[i].base64) options:0]))];
      }
    }
  }
  return found;
}

static double verify_date;

// The result, the length of the chain, and what is wrong with which certificate of it
static NSString *evaluate(id policy, NSString *names, NSString *anchors) {
  SecTrustRef trust;
  SecTrustResultType type;
  SecTrustCreateWithCertificates((__bridge CFArrayRef) certificates_of(names), (__bridge CFTypeRef) policy, &trust);
  if (anchors) {
    SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef) certificates_of(anchors));
  }
  if (verify_date) {
    SecTrustSetVerifyDate(trust, (__bridge CFDateRef) [NSDate dateWithTimeIntervalSince1970:verify_date]);
  }
  if (SecTrustEvaluate(trust, &type) != errSecSuccess) {
    return @"failed";
  }
  NSMutableString *text = [NSMutableString stringWithFormat:@"%u %ld", type, (long) SecTrustGetCertificateCount(trust)];
  CFDictionaryRef (*copy_result)(SecTrustRef) = dlsym(RTLD_DEFAULT, "SecTrustCopyResult");
  [CFBridgingRelease(copy_result(trust))[@"TrustResultDetails"] enumerateObjectsUsingBlock:^(NSDictionary *details, NSUInteger index, BOOL *stop) {
    for (NSString *check in [details.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
      [text appendFormat:@" %@@%lu", check, (unsigned long) index];
    }
  }];
  CFRelease(trust);
  return text;
}

static id ssl(NSString *host) {
  return CFBridgingRelease(SecPolicyCreateSSL(true, (__bridge CFStringRef) host));
}

#define EVALUATE(policy, names, anchors, expected) CHECK([evaluate(policy, names, anchors) isEqual:@expected])
#define HOST(name, host, expected) EVALUATE(ssl(@host), @name " middle", @"root", expected)

API int security_chains() {
  @autoreleasepool {
    id policy = ssl(@"www.unidbg.test"), basic = CFBridgingRelease(SecPolicyCreateBasicX509());
    EVALUATE(policy, @"leaf middle", @"root", "4 3");
    EVALUATE(policy, @"leaf root middle", @"root", "4 3");
    EVALUATE(policy, @"leaf middle root", nil, "5 3 AnchorTrusted@2");
    EVALUATE(policy, @"leaf middle", nil, "5 2 AnchorTrusted@1");
    EVALUATE(policy, @"leaf", @"root", "5 1 AnchorTrusted@0");
    EVALUATE(policy, @"leaf", @"middle", "4 2");
    EVALUATE(policy, @"leaf middle", @"leaf", "4 1");
    EVALUATE(policy, @"self", nil, "5 1 AnchorTrusted@0");
    EVALUATE(policy, @"self", @"self", "4 1");
    EVALUATE(policy, @"forged middle", @"root", "5 1 AnchorTrusted@0");
    EVALUATE(basic, @"leaf middle", @"root", "4 3");
    EVALUATE((@[policy, basic]), @"leaf middle", @"root", "4 3");
    EVALUATE((@[basic, ssl(@"x")]), @"leaf middle", @"root", "5 3 SSLHostname@0");

    // Issuers that must not be one
    EVALUATE(policy, @"below_no_ca no_ca", @"root", "5 3 BasicContraints@1");
    EVALUATE(policy, @"deep below_short short", @"root", "5 4 BasicContraints@1");
    EVALUATE(policy, @"below_old old", @"root", "5 3 ValidIntermediates@1");
    EVALUATE(policy, @"below_no_sign no_sign", @"root", "5 3 KeyUsage@1");
    EVALUATE(policy, @"same_id with_id", @"root", "4 3");
    EVALUATE(policy, @"other_id with_id", @"root", "5 3 IdLinkage@0");

    EVALUATE(policy, @"expired middle", @"root", "5 3 ValidLeaf@0");
    verify_date = 1600000000;
    EVALUATE(policy, @"expired middle", @"root", "5 3 ValidIntermediates@1 ValidRoot@2");
    verify_date = 0;
  }
  return 0;
}

API int security_hosts() {
  @autoreleasepool {
    HOST("leaf", "WWW.unidbg.test.", "4 3");
    HOST("leaf", "unidbg.test", "5 3 SSLHostname@0");
    HOST("no_names", "www.unidbg.test", "4 3");
    HOST("other_name", "www.unidbg.test", "5 3 SSLHostname@0");
    HOST("other_name", "other.unidbg.test", "4 3");
    HOST("wildcard", "www.unidbg.test", "4 3");
    HOST("wildcard", "a.www.unidbg.test", "5 3 SSLHostname@0");
    HOST("wildcard", "unidbg.test", "5 3 SSLHostname@0");
    HOST("part", "www.unidbg.test", "4 3");
    HOST("part", "xyz.unidbg.test", "5 3 SSLHostname@0");
    HOST("address", "127.0.0.1", "4 3");
    HOST("address", "127.0.0.2", "5 3 SSLHostname@0");
    HOST("no_subject", "www.unidbg.test", "4 3"); // the device refuses it, though its other name is critical

    HOST("server", "www.unidbg.test", "4 3");
    HOST("client", "www.unidbg.test", "5 3 ExtendedKeyUsage@0");
    EVALUATE(CFBridgingRelease(SecPolicyCreateSSL(false, NULL)), @"client middle", @"root", "4 3");
    HOST("critical", "www.unidbg.test", "5 3 CriticalExtensions@0");
    HOST("unknown", "www.unidbg.test", "4 3");
  }
  return 0;
}
