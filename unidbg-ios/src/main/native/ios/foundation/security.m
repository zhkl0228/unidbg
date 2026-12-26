#import "security.h"
#import "security_errors.h"

// What newer systems added to Security, which that of iOS 7.1 does not have. The functions for keys are in security_keys.m.

#pragma mark Constants

#define CONSTANTS(X) \
  X(kSecAttrAccessControl, "accc") \
  X(kSecAttrAccessGroupToken, "com.apple.token") \
  X(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, "akpu") \
  X(kSecAttrKeyTypeECSECPrimeRandom, "73") /* as kSecAttrKeyTypeEC */ \
  X(kSecAttrPersistantReference, "persistref") \
  X(kSecAttrPersistentReference, "persistref") \
  X(kSecAttrSyncViewHint, "vwht") \
  X(kSecAttrTokenID, "tkid") \
  X(kSecAttrTokenIDSecureEnclave, "com.apple.setoken") \
  X(kSecImportToMemoryOnly, "memory") \
  X(kSecMatchHostOrSubdomainOfHost, "m_HostOrSubdomainOfHost") \
  X(kSecPolicyAppleEAPClient, "1.2.840.113635.100.1.9.2") \
  X(kSecPolicyAppleEAPServer, "1.2.840.113635.100.1.9.1") \
  X(kSecPolicyAppleIPSecClient, "1.2.840.113635.100.1.11.2") \
  X(kSecPolicyAppleIPSecServer, "1.2.840.113635.100.1.11.1") \
  X(kSecPolicyApplePayIssuerEncryption, "1.2.840.113635.100.1.39") \
  X(kSecPolicyAppleSSLClient, "1.2.840.113635.100.1.3.2") \
  X(kSecPolicyAppleSSLServer, "1.2.840.113635.100.1.3.1") \
  X(kSecPolicyMacAppStoreReceipt, "1.2.840.113635.100.1.19") \
  X(kSecPropertyTypeArray, "array") \
  X(kSecPropertyTypeNumber, "number") \
  X(kSecSharedPassword, "spwd") \
  X(kSecTrustCertificateTransparency, "TrustCertificateTransparency") \
  X(kSecTrustCertificateTransparencyWhiteList, "TrustCertificateTransparencyWhiteList") \
  X(kSecTrustQCStatements, "TrustQCStatements") \
  X(kSecTrustQWACValidation, "TrustQWACValidation") \
  X(kSecUseAuthenticationContext, "u_AuthCtx") \
  X(kSecUseAuthenticationUI, "u_AuthUI") \
  X(kSecUseAuthenticationUIAllow, "u_AuthUIA") \
  X(kSecUseAuthenticationUIFail, "u_AuthUIF") \
  X(kSecUseAuthenticationUISkip, "u_AuthUIS") \
  X(kSecUseDataProtectionKeychain, "nleg") \
  X(kSecUseNoAuthenticationUI, "u_NoAuthUI") \
  X(kSecUseOperationPrompt, "u_OpPrompt") \
  X(kSSLSessionConfig_3DES_fallback, "3DES_fallback") \
  X(kSSLSessionConfig_ATSv1, "ATSv1") \
  X(kSSLSessionConfig_ATSv1_noPFS, "ATSv1_noPFS") \
  X(kSSLSessionConfig_RC4_fallback, "RC4_fallback") \
  X(kSSLSessionConfig_TLSv1_3DES_fallback, "TLSv1_3DES_fallback") \
  X(kSSLSessionConfig_TLSv1_RC4_fallback, "TLSv1_RC4_fallback") \
  X(kSSLSessionConfig_TLSv1_fallback, "TLSv1_fallback") \
  X(kSSLSessionConfig_anonymous, "anonymous") \
  X(kSSLSessionConfig_default, "default") \
  X(kSSLSessionConfig_legacy, "legacy") \
  X(kSSLSessionConfig_legacy_DHE, "legacy_DHE") \
  X(kSSLSessionConfig_standard, "standard")

#define DEFINE(name, value) const CFStringRef name = CFSTR(value);
CONSTANTS(DEFINE)

#pragma mark Errors

void security_fail(CFErrorRef *error, OSStatus status, NSString *format, ...) {
  if (error) {
    va_list arguments;
    va_start(arguments, format);
    NSString *description = [[[NSString alloc] initWithFormat:format arguments:arguments] autorelease];
    va_end(arguments);
    *error = CFErrorCreate(NULL, kCFErrorDomainOSStatus, status, (__bridge CFDictionaryRef) @{ID(kCFErrorDescriptionKey): description, @"numberOfErrorsDeep": @0});
  }
}

CFStringRef SecCopyErrorMessageString(OSStatus status, void *reserved) {
  for (int i = 0; i < sizeof error_messages / sizeof *error_messages; i++) {
    if (error_messages[i].status == status) {
      return CFStringCreateWithCString(NULL, error_messages[i].message, kCFStringEncodingUTF8);
    }
  }
  return CFStringCreateWithFormat(NULL, NULL, CFSTR("OSStatus %d"), status);
}

#pragma mark Certificates

CFArrayRef SecCertificateCopyCommonNames(SecCertificateRef certificate); // NULL for none
CFArrayRef SecCertificateCopyRFC822Names(SecCertificateRef certificate); // NULL for none
CFDataRef SecCertificateGetNormalizedIssuerContent(SecCertificateRef certificate);
CFDataRef SecCertificateGetNormalizedSubjectContent(SecCertificateRef certificate);
CFAbsoluteTime SecCertificateNotValidBefore(SecCertificateRef certificate);
CFAbsoluteTime SecCertificateNotValidAfter(SecCertificateRef certificate);

SecKeyRef SecCertificateCopyKey(SecCertificateRef certificate) {
  return SecCertificateCopyPublicKey(certificate);
}

OSStatus SecCertificateCopyCommonName(SecCertificateRef certificate, CFStringRef *name) {
  NSArray *names = CFBridgingRelease(SecCertificateCopyCommonNames(certificate));
  if (!names) {
    return -26276; // errSecInternal
  }
  *name = (CFStringRef) CFBridgingRetain(names.lastObject);
  return errSecSuccess;
}

OSStatus SecCertificateCopyEmailAddresses(SecCertificateRef certificate, CFArrayRef *addresses) {
  *addresses = SecCertificateCopyRFC822Names(certificate) ?: CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
  return errSecSuccess;
}

CFDataRef SecCertificateCopySerialNumberData(SecCertificateRef certificate, CFErrorRef *error) {
  return SecCertificateCopySerialNumber(certificate);
}

CFDateRef SecCertificateCopyNotValidBeforeDate(SecCertificateRef certificate) {
  return CFDateCreate(NULL, SecCertificateNotValidBefore(certificate));
}

CFDateRef SecCertificateCopyNotValidAfterDate(SecCertificateRef certificate) {
  return CFDateCreate(NULL, SecCertificateNotValidAfter(certificate));
}

/** The names of a certificate are there without the head of their sequence. */
static CFDataRef copy_sequence(CFDataRef given) {
  NSData *content = (__bridge NSData *) given;
  NSUInteger length = content.length;
  NSMutableData *sequence = [NSMutableData dataWithBytes:"\x30" length:1];
  if (length < 0x80) {
    [sequence appendBytes:&(uint8_t) {length} length:1];
  } else {
    int count = length > 0xffff ? 3 : length > 0xff ? 2 : 1; // of the bytes of the length
    [sequence appendBytes:&(uint8_t) {0x80 | count} length:1];
    [sequence appendBytes:(uint8_t *) &(uint32_t) {CFSwapInt32HostToBig((uint32_t) length)} + 4 - count length:count];
  }
  [sequence appendData:content];
  return (CFDataRef) CFBridgingRetain(sequence);
}

CFDataRef SecCertificateCopyNormalizedIssuerSequence(SecCertificateRef certificate) {
  return copy_sequence(SecCertificateGetNormalizedIssuerContent(certificate));
}

CFDataRef SecCertificateCopyNormalizedSubjectSequence(SecCertificateRef certificate) {
  return copy_sequence(SecCertificateGetNormalizedSubjectContent(certificate));
}

#pragma mark Trust

typedef struct {
  bool present, critical, is_ca, has_path_length;
  uint32_t path_length;
} BasicConstraints;

const BasicConstraints *SecCertificateGetBasicConstraints(SecCertificateRef certificate); // NULL when it has none
CFArrayRef SecTrustGetDetails(SecTrustRef trust); // what is wrong with each certificate: the names of the checks that failed

// As what a trust fails, the one that counts more first
enum { NOT_COMPLIANT, NOT_TRUSTED, NOT_PERMITTED, OTHER_NAME, EXPIRED };

static NSString *const TRUST_ERRORS[] = {
  [NOT_COMPLIANT] = @"“%@” certificate is not standards compliant",
  [NOT_TRUSTED] = @"“%@” certificate is not trusted",
  [NOT_PERMITTED] = @"“%@” certificate is not permitted for this usage",
  [OTHER_NAME] = @"“%@” certificate name does not match input",
  [EXPIRED] = @"“%@” certificate is expired"
};

typedef struct {
  NSString *name; // as the system calls it, which has it from securityd
  int kind;
  OSStatus status;
  NSString *text;
} Check;

static const Check CHECKS[] = {
  {@"BasicContraints", NOT_COMPLIANT, errSecNoBasicConstraints, @"Basic constraints are required but missing"}, // as it is written there
  {@"CriticalExtensions", NOT_COMPLIANT, errSecUnknownCriticalExtensionFlag, @"Found unknown critical extensions"},
  {@"IdLinkage", NOT_COMPLIANT, errSecInvalidIDLinkage, @"SubjectKeyID/AuthorityKeyID mismatch in chain"},
  {@"NonEmptySubject", NOT_COMPLIANT, errSecInvalidSubjectName, @"Certificate missing a name"},
  {@"AnchorTrusted", NOT_TRUSTED, errSecNotTrusted, @"Root is not trusted"},
  {@"ExtendedKeyUsage", NOT_PERMITTED, errSecInvalidExtendedKeyUsage, @"Extended key usage does not match certificate usage"},
  {@"KeyUsage", NOT_PERMITTED, errSecInvalidKeyUsageForPolicy, @"Key usage does not match certificate usage"},
  {@"SSLHostname", OTHER_NAME, errSecHostNameMismatch, @"SSL hostname does not match name(s) in certificate"},
  {@"ValidIntermediates", EXPIRED, errSecCertificateExpired, @"Certificate is not temporally valid"},
  {@"ValidLeaf", EXPIRED, errSecCertificateExpired, @"Certificate is not temporally valid"},
  {@"ValidRoot", EXPIRED, errSecCertificateExpired, @"Certificate is not temporally valid"}
};

// Newer systems tell the end of a chain that has an issuer from a root that nobody trusts, and what is wrong with an issuer
static const Check MISSING_INTERMEDIATE = {@"MissingIntermediate", NOT_TRUSTED, errSecCreateChainFailed, @"Unable to build chain to root (possible missing intermediate)"};
static const Check NO_CA = {@"BasicConstraintsCA", NOT_COMPLIANT, errSecNoBasicConstraintsCA, @"Non-CA certificate used as a CA"};
static const Check PATH_LENGTH = {@"BasicConstraintsPathLen", NOT_COMPLIANT, errSecPathLengthConstraintExceeded, @"Chain exceeded constrained path length"};

static const Check *find_check(NSString *name, SecCertificateRef certificate) {
  const BasicConstraints *constraints = SecCertificateGetBasicConstraints(certificate);
  if ([name isEqual:@"BasicContraints"] && constraints) {
    return constraints->is_ca ? &PATH_LENGTH : &NO_CA;
  }
  if ([name isEqual:@"AnchorTrusted"] && !CFEqual(SecCertificateGetNormalizedIssuerContent(certificate), SecCertificateGetNormalizedSubjectContent(certificate))) {
    return &MISSING_INTERMEDIATE;
  }
  for (int i = 0; i < sizeof CHECKS / sizeof *CHECKS; i++) {
    if ([CHECKS[i].name isEqual:name]) {
      return &CHECKS[i];
    }
  }
  [NSException raise:NSInternalInconsistencyException format:@"Unknown check of a certificate: %@", name];
  return NULL;
}

CFArrayRef SecTrustCopyCertificateChain(SecTrustRef trust) {
  NSMutableArray *chain = [NSMutableArray array];
  for (CFIndex i = 0; i < SecTrustGetCertificateCount(trust); i++) {
    [chain addObject:ID(SecTrustGetCertificateAtIndex(trust, i))];
  }
  return (CFArrayRef) CFBridgingRetain(chain);
}

SecKeyRef SecTrustCopyKey(SecTrustRef trust) {
  return SecTrustCopyPublicKey(trust);
}

static CFErrorRef create_trust_error(SecTrustRef trust) {
  NSArray *chain = CFBridgingRelease(SecTrustCopyCertificateChain(trust)), *details = (__bridge NSArray *) SecTrustGetDetails(trust);
  NSMutableString *all = [NSMutableString string];
  const Check *first = NULL; // that counts most
  NSString *blamed = nil;
  for (NSUInteger i = 0; i < details.count; i++) {
    SecCertificateRef certificate = (__bridge SecCertificateRef) chain[i];
    NSString *summary = CFBridgingRelease(SecCertificateCopySubjectSummary(certificate));
    NSMutableArray *texts = [NSMutableArray array];
    for (NSString *name in details[i]) {
      const Check *check = find_check(name, certificate);
      if (![texts containsObject:check->text]) { // the only certificate of a chain is its leaf and its root
        [texts addObject:check->text];
      }
      if (!first || check->kind < first->kind) {
        first = check;
        blamed = summary;
      }
    }
    if (texts.count) {
      [all appendFormat:@"Certificate %lu “%@” has errors: %@;", (unsigned long) i, summary, [texts componentsJoinedByString:@", "]];
    }
  }
  NSError *underlying = [NSError errorWithDomain:NSOSStatusErrorDomain code:first->status userInfo:@{NSLocalizedDescriptionKey: all}];
  NSDictionary *info = @{NSLocalizedDescriptionKey: [NSString stringWithFormat:TRUST_ERRORS[first->kind], blamed], NSUnderlyingErrorKey: underlying};
  return (CFErrorRef) CFBridgingRetain([NSError errorWithDomain:NSOSStatusErrorDomain code:first->status userInfo:info]);
}

bool SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
  SecTrustResultType result;
  OSStatus status = SecTrustEvaluate(trust, &result);
  BOOL trusted = status == errSecSuccess && (result == kSecTrustResultProceed || result == kSecTrustResultUnspecified);
  if (error) {
    *error = trusted ? NULL : status ? CFErrorCreate(NULL, kCFErrorDomainOSStatus, status, NULL) : create_trust_error(trust);
  }
  return trusted;
}

OSStatus SecTrustEvaluateAsyncWithError(SecTrustRef trust, dispatch_queue_t queue, SecTrustWithErrorCallback callback) {
  if (!trust || !queue || !callback) {
    return errSecParam;
  }
  CFRetain(trust);
  dispatch_async(queue, ^{
    CFErrorRef error;
    bool trusted = SecTrustEvaluateWithError(trust, &error);
    callback(trust, trusted, error);
    if (error) {
      CFRelease(error);
    }
    CFRelease(trust);
  });
  return errSecSuccess;
}

OSStatus SecTrustSetSignedCertificateTimestamps(SecTrustRef trust, CFArrayRef timestamps) {
  return errSecSuccess; // no policy asks for them
}

#pragma mark Access control

// It is a dictionary, so that it goes to the keychain as each other value does. These are the names in it.
#define PROTECTION @"prot"
#define OPERATIONS @"acl"

CFTypeID SecAccessControlGetTypeID(void) {
  return CFDictionaryGetTypeID();
}

SecAccessControlRef SecAccessControlCreateWithFlags(CFAllocatorRef allocator, CFTypeRef protection, SecAccessControlCreateFlags flags, CFErrorRef *error) {
  if (![@[@"ak", @"ck", @"dk", @"aku", @"cku", @"dku", @"akpu", @"f"] containsObject:ID(protection)]) {
    security_fail(error, errSecParam, @"SecAccessControl: invalid protection: %@", ID(protection));
    return NULL;
  }
  if (flags & kSecAccessControlOr && flags & kSecAccessControlAnd) {
    security_fail(error, errSecParam, @"only one logical operation can be set");
    return NULL;
  }
  if (flags & kSecAccessControlBiometryAny && flags & kSecAccessControlBiometryCurrentSet) {
    security_fail(error, errSecParam, @"only one bio constraint can be set");
    return NULL;
  }
  if (flags & kSecAccessControlUserPresence && flags & ~(kSecAccessControlUserPresence | kSecAccessControlApplicationPassword | kSecAccessControlPrivateKeyUsage)) {
    security_fail(error, errSecParam, @"kSecAccessControlUserPresence can be combined only with kSecAccessControlApplicationPassword and kSecAccessControlPrivateKeyUsage");
    return NULL;
  }

  NSMutableDictionary *constraints = [NSMutableDictionary dictionary]; // what the user has to do
  if (flags & kSecAccessControlUserPresence) {
    constraints[@"cpo"] = @"DeviceOwnerAuthentication";
  }
  if (flags & kSecAccessControlDevicePasscode) {
    constraints[@"cup"] = @YES;
  }
  if (flags & kSecAccessControlBiometryAny) {
    constraints[@"cbio"] = @{@"pbioc": [NSData data]};
  }
  if (flags & kSecAccessControlBiometryCurrentSet) {
    constraints[@"cbio"] = @{@"pbioc": [NSData data], @"pbioh": [NSData data]};
  }
  if (flags & kSecAccessControlCompanion) {
    constraints[@"cwtch"] = @YES;
  }
  if (constraints.count > 1) {
    constraints[@"pkofn"] = flags & kSecAccessControlOr ? @1 : @(constraints.count); // how many of them
  }
  id constraint = constraints.count ? constraints : @YES;

  NSMutableDictionary *operations = [NSMutableDictionary dictionary];
  if (flags & kSecAccessControlApplicationPassword) {
    operations[@"prp"] = @YES;
  }
  if (flags & kSecAccessControlPrivateKeyUsage) {
    [operations addEntriesFromDictionary:@{@"osgn": constraint, @"ock": constraint, @"okd": constraint, @"oa": @YES, @"odel": @YES}];
  } else if (constraints.count) {
    [operations addEntriesFromDictionary:@{@"od": constraint, @"oe": @YES, @"odel": @YES}];
  } else {
    operations[@"dacl"] = @YES;
  }
  return (SecAccessControlRef) CFBridgingRetain(@{PROTECTION: ID(protection), OPERATIONS: operations});
}
