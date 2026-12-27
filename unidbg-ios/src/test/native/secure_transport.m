#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import "security_vectors.h"

// What newer systems added to SecureTransport, and the passwords that an app shares with Safari. A client and a server in this
// process have a connection of two buffers. The functions up to tls_aes_gcm return 0 on macOS as well. For the others
// of TLS it does something else, as told there.

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define ID(value) ((__bridge id) (value))

// Of the key rsa2048 in security_vectors.h, signed with it as well, for www.unidbg.test
static NSString *const SERVER_CERTIFICATE = @"MIIC8TCCAdmgAwIBAgIBATANBgkqhkiG9w0BAQsFADArMQ8wDQYDVQQKDAZ1bmlkYmcxGDAWBgNVBAMMD3d3dy51bmlkYmcudGVzdDAgFw0yNjAxMDEwMDAwMDBaGA8yMTAwMDEwMTAwMDAwMFowKzEPMA0GA1UECgwGdW5pZGJnMRgwFgYDVQQDDA93d3cudW5pZGJnLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCidQ+BOTNCRH3nRE/of9LW86I8zU9rDD/61hrZaCyQ80cLrqQqXhUm4tmd+75by1bSlTXxpV90kIIzzVwxGLYQwk5sOmeJby9H4AC2g0nxx38EOFabM0lUPfxCzPd/ZtJN02ozoRo/ZkhKupZ7CoiQKVycJFYRwxQPB/TsNUqg9A2nVlZ1bc5KJtAMIU5ff1Dz6TLKVjhavynGXdpUdwCbqbYnKSfOvJ0gL5dRr6zHpSwap1e+1MZM8bXSXmc8TMNeukNhtVWdLKFGnh5qh4H0lX5683ybImWj82qd3aeRMhIVm2KeISB52Kw23mQ+pL5qzANS1WWLdUoTb1s+uR39AgMBAAGjHjAcMBoGA1UdEQQTMBGCD3d3dy51bmlkYmcudGVzdDANBgkqhkiG9w0BAQsFAAOCAQEAFc+neEgItUo0mcjdzY7Wap9ucbBENGi4Hf4LkSMBRJK2bzYdyrSxrMKnF/AaQhQ2qJxx7lM3z3gseJKeBKO+lLlycaijXYC5S7/PCbl6hKhpenogCqts9xT4Xb1i4+K4ES4PuMdFdW/lIfiIKD/iwgPW6M/OtJj0xm83Q27pG5rzIAHxqlRdh/+yAih4g/Cf48pUnd0WZALOs0WmO62U+3SAcm7d83Y3tZaZFHs713HDYTDaTquYQbevqU64szR/Hi2BoPyFb1kccv279dIvTS+7j+ncF11OqZdnANQpGaicpse46z8Fuom78t5VLo60nd+xTnWU2XQM4WONEKLgWg==";

SecIdentityRef SecIdentityCreate(CFAllocatorRef allocator, SecCertificateRef certificate, SecKeyRef key);

#pragma mark Connection

@interface Side : NSObject {
@public
  SSLContextRef context;
  NSMutableData *received, *sent;
  __weak Side *other;
}
@end

@implementation Side
- (void)dealloc {
  CFRelease(context);
}
@end

static OSStatus receive(SSLConnectionRef connection, void *data, size_t *length) {
  NSMutableData *received = ((__bridge Side *) connection)->received;
  size_t wanted = *length;
  *length = MIN(wanted, received.length);
  [received getBytes:data length:*length];
  [received replaceBytesInRange:NSMakeRange(0, *length) withBytes:NULL length:0];
  return *length < wanted ? errSSLWouldBlock : errSecSuccess;
}

static OSStatus send_to_other(SSLConnectionRef connection, const void *data, size_t *length) {
  Side *side = (__bridge Side *) connection;
  [side->sent appendBytes:data length:*length];
  [side->other->received appendBytes:data length:*length];
  return errSecSuccess;
}

static Side *make_side(SSLProtocolSide protocol_side, SSLConnectionType type) {
  Side *side = [Side new];
  side->context = SSLCreateContext(NULL, protocol_side, type);
  side->received = [NSMutableData data];
  side->sent = [NSMutableData data];
  SSLSetIOFuncs(side->context, receive, send_to_other);
  SSLSetConnection(side->context, (__bridge void *) side);
  return side;
}

static Side *client, *server;

static void make_sides_of(SSLConnectionType type) {
  client = make_side(kSSLClientSide, type);
  server = make_side(kSSLServerSide, type);
  client->other = server;
  server->other = client;
  SSLSetSessionOption(client->context, kSSLSessionOptionBreakOnServerAuth, true);

  id certificate = CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef) [[NSData alloc] initWithBase64EncodedString:SERVER_CERTIFICATE options:0]));
  NSDictionary *attributes = @{ID(kSecAttrKeyType): ID(kSecAttrKeyTypeRSA), ID(kSecAttrKeyClass): ID(kSecAttrKeyClassPrivate)};
  id key = CFBridgingRelease(SecKeyCreateWithData((__bridge CFDataRef) [[NSData alloc] initWithBase64EncodedString:@(keys[0].private) options:0], (__bridge CFDictionaryRef) attributes, NULL));
  id identity = CFBridgingRelease(SecIdentityCreate(NULL, (__bridge SecCertificateRef) certificate, (__bridge SecKeyRef) key));
  SSLSetCertificate(server->context, (__bridge CFArrayRef) @[identity]);
}

static void make_sides() {
  make_sides_of(kSSLStreamType);
}

/** @return the first error, 0 when both sides are ready */
static OSStatus handshake() {
  OSStatus of_client = errSSLWouldBlock, of_server = errSSLWouldBlock;
  while (of_client || of_server) {
    if (of_client && (of_client = SSLHandshake(client->context)) && of_client != errSSLWouldBlock && of_client != errSSLServerAuthCompleted) {
      return of_client;
    }
    if (of_server && (of_server = SSLHandshake(server->context)) && of_server != errSSLWouldBlock) {
      return of_server;
    }
  }
  return errSecSuccess;
}

/** Goes on up to where the client has to check the certificate. */
static OSStatus begin_handshake() {
  OSStatus status = errSSLWouldBlock;
  while (status == errSSLWouldBlock) {
    status = SSLHandshake(client->context);
    SSLHandshake(server->context);
  }
  return status;
}

static BOOL transfer(Side *from, Side *to, const char *text) {
  char buffer[100] = "";
  size_t length = strlen(text), count = 0;
  return SSLWrite(from->context, text, length, &count) == errSecSuccess && count == length
      && SSLRead(to->context, buffer, length, &count) == errSecSuccess && count == length && !strcmp(buffer, text);
}

#pragma mark Hello

static int number(const uint8_t *data) {
  return data[0] << 8 | data[1];
}

/** The first message of a side, which has a record of its own. */
static const uint8_t *hello_of(Side *side) {
  return (const uint8_t *) side->sent.bytes + 9;
}

static NSArray *suites_of(Side *side) {
  const uint8_t *suites = hello_of(side) + 34;
  suites += 1 + *suites;
  NSMutableArray *result = [NSMutableArray array];
  for (int i = 0; i < number(suites); i += 2) {
    [result addObject:@(number(suites + 2 + i))];
  }
  return result;
}

/** @return nil when a hello does not have it, and @"wrong" when the lengths do not agree */
static id extension_of(Side *side, int type) {
  const uint8_t *hello = hello_of(side), *end = (const uint8_t *) side->sent.bytes + 5 + number((const uint8_t *) side->sent.bytes + 3);
  if (end - hello != number(hello - 2)) {
    if (hello[-4] != 2) { // the other messages of a server may be in the record as well
      return @"wrong";
    }
    end = hello + number(hello - 2);
  }
  const uint8_t *next = hello + 34;
  next += 1 + *next;
  if (hello[-4] == 1) {
    next += 2 + number(next);
    next += 1 + *next;
  } else {
    next += 3;
  }
  if (next == end) {
    return nil;
  }
  if (end - next - 2 != number(next)) {
    return @"wrong";
  }
  for (next += 2; next < end; next += 4 + number(next + 2)) {
    if (number(next) == type) {
      return [NSData dataWithBytes:next + 4 length:number(next + 2)];
    }
  }
  return next == end ? nil : @"wrong";
}

/** @return level and description of each alert that a side has sent, none of which is encrypted during a handshake */
static NSArray *alerts_of(Side *side) {
  NSMutableArray *alerts = [NSMutableArray array];
  const uint8_t *records = side->sent.bytes;
  for (int i = 0; i < side->sent.length; i += 5 + number(records + i + 3)) {
    if (records[i] == 21) {
      [alerts addObject:[NSString stringWithFormat:@"%d %d", records[i + 5], records[i + 6]]];
    }
  }
  return alerts;
}

#pragma mark Protocols

static OSStatus set_protocols(Side *side, NSArray *protocols) {
  return SSLSetALPNProtocols(side->context, (__bridge CFArrayRef) protocols);
}

/** @return nil when there are none */
static NSArray *protocols_of(Side *side) {
  CFArrayRef protocols = NULL;
  OSStatus status = SSLCopyALPNProtocols(side->context, &protocols);
  NSArray *result = CFBridgingRelease(protocols);
  return status == errSecSuccess ? result : status == errSecParam && !result ? nil : @[@"wrong"];
}

static NSData *data_of(const char *bytes, size_t length) {
  return [NSData dataWithBytes:bytes length:length];
}

/** Gives the client the hello of a server with this extension, or none. */
static OSStatus answer(const char *extension, size_t length) {
  uint8_t hello[200] = {22, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3};
  size_t end = 11 + 32;
  const uint8_t choice[] = {0, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA >> 8, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA & 0xff, 0, 0, length};
  memcpy(hello + end, choice, sizeof choice);
  end += sizeof choice;
  memcpy(hello + end, extension, length);
  end += length;
  hello[4] = end - 5;
  hello[8] = end - 9;
  SSLHandshake(client->context);
  [client->received appendBytes:hello length:end];
  return SSLHandshake(client->context);
}

#define ANSWER(extension) answer(extension, sizeof extension - 1)

/** What a client tells of the protocols that it knows, and which one the server takes. */
API int tls_protocols() {
  @autoreleasepool {
    make_sides();
    CHECK(set_protocols(client, @[@"h2", @"http/1.1"]) == errSecSuccess);
    CHECK(!protocols_of(client));
    SSLSetPeerDomainName(client->context, "www.unidbg.test", 15);
    CHECK(ANSWER("\0\x10\0\5\0\3\2h2") == errSSLWouldBlock);
    CHECK([extension_of(client, 16) isEqual:data_of("\0\14\2h2\10http/1.1", 14)]);
    CHECK([extension_of(client, 0) length] == 20);
    CHECK([protocols_of(client) isEqual:@[@"h2"]]);

    make_sides(); // with no protocols the connection is as always
    CHECK(handshake() == errSecSuccess);
    CHECK(!extension_of(client, 16) && !extension_of(server, 16) && !protocols_of(client) && !protocols_of(server));
    CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));

    make_sides(); // the last ones count, and a server need not know any
    CHECK(set_protocols(client, @[@"spdy/3"]) == errSecSuccess && set_protocols(client, @[@"h2"]) == errSecSuccess);
    CHECK(handshake() == errSecSuccess);
    CHECK([extension_of(client, 16) isEqual:data_of("\0\3\2h2", 5)] && !protocols_of(client));
    CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));

    make_sides();
    CHECK(set_protocols(client, nil) == errSecParam && set_protocols(client, @[]) == errSecParam);
    NSMutableArray *protocols = [NSMutableArray array];
    for (int i = 0; i < 64; i++) {
      [protocols addObject:@"abc"];
    }
    CHECK(set_protocols(client, protocols) == errSecParam); // they have 256 bytes
    [protocols removeLastObject];
    CHECK(set_protocols(client, protocols) == errSecSuccess);
    CHECK(SSLCopyALPNProtocols(client->context, NULL) == errSecParam);

    CHECK(ANSWER("\0\x10\0\2\0\0") == errSSLProtocol); // no protocol
    CHECK([alerts_of(client) isEqual:@[@"2 47"]] || !alerts_of(client).count);
    make_sides(); // the client has none
    CHECK(ANSWER("\0\x10\0\5\0\3\2h2") == errSSLProtocol);
    CHECK(!protocols_of(client));
    return 0;
  }
}

/** The host that a client asks a server for. */
API int tls_server_name() {
  @autoreleasepool {
    make_sides();
    size_t length = 100;
    CHECK(SSLCopyRequestedPeerNameLength(server->context, &length) == errSecSuccess && length == 0);
    SSLSetPeerDomainName(client->context, "www.unidbg.test", 15);
    CHECK(handshake() == errSecSuccess);
    CHECK(SSLCopyRequestedPeerNameLength(server->context, &length) == errSecSuccess && length == 16);
    char name[100] = "";
    length = 15;
    CHECK(SSLCopyRequestedPeerName(server->context, name, &length) == errSSLBufferOverflow && length == 15 && !*name);
    length = sizeof name;
    CHECK(SSLCopyRequestedPeerName(server->context, name, &length) == errSecSuccess && length == 16 && !strcmp(name, "www.unidbg.test"));

    make_sides();
    CHECK(handshake() == errSecSuccess);
    length = sizeof name;
    CHECK(SSLCopyRequestedPeerName(server->context, name, &length) == errSecSuccess && length == 0);
    return 0;
  }
}

static NSArray *enabled_suites(SSLContextRef context) {
  SSLCipherSuite suites[200];
  size_t count = 200;
  SSLGetEnabledCiphers(context, suites, &count);
  NSMutableArray *result = [NSMutableArray array];
  for (size_t i = 0; i < count; i++) {
    [result addObject:@(suites[i])];
  }
  return result;
}

/** @return 0 when the client offers this version, the suites that are expected, and none that is not */
static int configure(CFStringRef configuration, int version, NSArray *expected, NSArray *others) {
  make_sides();
  CHECK(SSLSetSessionConfig(client->context, configuration) == errSecSuccess);
  NSArray *enabled = enabled_suites(client->context);
  SSLHandshake(client->context);
  CHECK(number(hello_of(client)) == version);
  NSArray *suites = suites_of(client);
  NSUInteger last = 0;
  for (id suite in expected) {
    CHECK([enabled containsObject:suite] && [suites containsObject:suite]);
    CHECK([suites indexOfObject:suite] > last); // in this order
    last = [suites indexOfObject:suite];
  }
  for (id suite in others) {
    CHECK(![enabled containsObject:suite] && ![suites containsObject:suite]);
  }
  return 0;
}

#define CONFIGURE(...) do { int line = configure(__VA_ARGS__); if (line) return __LINE__ * 10000 + line; } while (0)

API int tls_configurations() {
  @autoreleasepool {
    NSArray *gcm = @[@(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384), @(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)];
    NSArray *secret = @[@(TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256), @(TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA), @(TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)];
    NSArray *rsa = @[@(TLS_RSA_WITH_AES_256_CBC_SHA), @(TLS_RSA_WITH_AES_128_CBC_SHA)], *triple_des = @[@(SSL_RSA_WITH_3DES_EDE_CBC_SHA)];
    NSArray *dhe = @[@(TLS_DHE_RSA_WITH_AES_256_CBC_SHA), @(TLS_DHE_RSA_WITH_AES_128_CBC_SHA)], *rc4 = @[@(TLS_ECDHE_RSA_WITH_RC4_128_SHA), @(SSL_RSA_WITH_RC4_128_SHA)];
    NSArray *anonymous = @[@(TLS_DH_anon_WITH_AES_256_CBC_SHA), @(TLS_DH_anon_WITH_AES_128_CBC_SHA)];
#define AND(array) arrayByAddingObjectsFromArray:array
    for (NSString *name in @[ID(kSSLSessionConfig_default), ID(kSSLSessionConfig_legacy), ID(kSSLSessionConfig_RC4_fallback), ID(kSSLSessionConfig_3DES_fallback)]) {
      CONFIGURE((__bridge CFStringRef) name, 0x303, [[[gcm AND(secret)] AND(rsa)] AND(triple_des)], [[dhe AND(rc4)] AND(anonymous)]);
    }
    for (NSString *name in @[ID(kSSLSessionConfig_TLSv1_fallback), ID(kSSLSessionConfig_TLSv1_RC4_fallback), ID(kSSLSessionConfig_TLSv1_3DES_fallback)]) {
      CONFIGURE((__bridge CFStringRef) name, 0x301, [[secret AND(rsa)] AND(triple_des)], [[dhe AND(rc4)] AND(anonymous)]);
    }
    CONFIGURE(kSSLSessionConfig_standard, 0x303, [[gcm AND(secret)] AND(rsa)], [[[dhe AND(rc4)] AND(triple_des)] AND(anonymous)]);
    CONFIGURE(kSSLSessionConfig_ATSv1_noPFS, 0x303, [[gcm AND(secret)] AND(rsa)], [[[dhe AND(rc4)] AND(triple_des)] AND(anonymous)]);
    CONFIGURE(kSSLSessionConfig_ATSv1, 0x303, [gcm AND(secret)], [[[[dhe AND(rc4)] AND(triple_des)] AND(anonymous)] AND(rsa)]);
    CONFIGURE(kSSLSessionConfig_legacy_DHE, 0x303, [[[gcm AND(secret)] AND(dhe)] AND(rsa)], [rc4 AND(anonymous)]);
    CONFIGURE(kSSLSessionConfig_anonymous, 0x303, anonymous, [[[secret AND(dhe)] AND(rc4)] AND(rsa)]);

    make_sides();
    CHECK(SSLSetSessionConfig(client->context, CFSTR("other")) == errSecParam);
    CHECK(SSLSetSessionTicketsEnabled(client->context, true) == errSecSuccess);
    CHECK(SSLSetOCSPResponse(server->context, (__bridge CFDataRef) data_of("response", 8)) == errSecSuccess && SSLSetOCSPResponse(server->context, NULL) == errSecParam);
    CHECK(SSLSetSessionConfig(client->context, kSSLSessionConfig_ATSv1_noPFS) == errSecSuccess && SSLSetSessionConfig(server->context, kSSLSessionConfig_standard) == errSecSuccess);
    CHECK(handshake() == errSecSuccess);
    CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));
    SSLProtocol version;
    CHECK(SSLGetNegotiatedProtocolVersion(client->context, &version) == errSecSuccess && version == kTLSProtocol12);
    return 0;
  }
}

#pragma mark Not as on macOS

/** Sends so many bytes, which may need more than one record. */
static BOOL transfer_bytes(Side *from, Side *to, size_t size) {
  NSMutableData *data = [NSMutableData dataWithLength:size], *received = [NSMutableData dataWithLength:size];
  for (size_t i = 0; i < size; i++) {
    ((uint8_t *) data.mutableBytes)[i] = i * 7 + size;
  }
  size_t count = 0, all = 0;
  if (SSLWrite(from->context, data.bytes, size, &count) != errSecSuccess || count != size) {
    return NO;
  }
  while (all < size && SSLRead(to->context, received.mutableBytes + all, size - all, &count) == errSecSuccess) {
    all += count;
  }
  return all == size && [received isEqual:data];
}

static OSStatus handshake_with(SSLCipherSuite suite, SSLProtocol client_version, SSLProtocol server_version) {
  make_sides();
  SSLSetProtocolVersionMax(client->context, client_version);
  SSLSetProtocolVersionMax(server->context, server_version);
  if (suite) {
    SSLSetEnabledCiphers(client->context, &suite, 1);
    SSLSetEnabledCiphers(server->context, &suite, 1);
  }
  return handshake();
}

static SSLCipherSuite suite_of(Side *side) {
  SSLCipherSuite suite = 0;
  SSLGetNegotiatedCipher(side->context, &suite);
  return suite;
}

/** The suites with AES-GCM, which are for TLS 1.2 only. */
API int tls_aes_gcm() {
  @autoreleasepool {
    const SSLCipherSuite suites[] = {TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256};
    for (int i = 0; i < 2; i++) {
      CHECK(handshake_with(suites[i], kTLSProtocol12, kTLSProtocol12) == errSecSuccess);
      CHECK(suite_of(client) == suites[i] && suite_of(server) == suites[i]);
      CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));
      const size_t sizes[] = {1, 15, 16, 17, 16384, 16385, 50000};
      for (int j = 0; j < 7; j++) {
        CHECK(transfer_bytes(client, server, sizes[j]) && transfer_bytes(server, client, sizes[j]));
      }
      // A record has 8 bytes of the nonce before the data and a tag of 16 behind it
      NSUInteger before = client->sent.length;
      CHECK(transfer_bytes(client, server, 10) && client->sent.length - before == 5 + 8 + 10 + 16);
      const uint8_t *record = (const uint8_t *) client->sent.bytes + before;
      CHECK(record[0] == 23 && number(record + 1) == 0x303 && number(record + 3) == 8 + 10 + 16);
    }

    size_t count;
    char buffer[10];
    CHECK(SSLWrite(client->context, "changed", 7, &count) == errSecSuccess); // on its way
    ((uint8_t *) server->received.mutableBytes)[5 + 8]++;
    CHECK(SSLRead(server->context, buffer, sizeof buffer, &count) == errSSLDecryptionFail && count == 0);
    CHECK(SSLRead(server->context, buffer, sizeof buffer, &count) == errSSLClosedAbort);

    // Not for a client that ends with TLS 1.1
    CHECK(handshake_with(0, kTLSProtocol11, kTLSProtocol12) == errSecSuccess);
    for (id suite in suites_of(client)) {
      int number = [suite intValue];
      CHECK(number < 0x9c || number > 0xa7);
      CHECK(number < 0xc02b || number > 0xc032);
    }
    CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));
    return 0;
  }
}

/** What the two agree on when nobody has set anything. That of macOS takes a suite with ECDHE, which a server of iOS 7.1 cannot. */
API int tls_chosen_suite() {
  @autoreleasepool {
    CHECK(handshake_with(0, kTLSProtocol12, kTLSProtocol12) == errSecSuccess);
    CHECK(suite_of(client) == TLS_RSA_WITH_AES_256_GCM_SHA384);
    NSArray *offered = suites_of(client);
    NSUInteger first = [offered[0] intValue] == TLS_EMPTY_RENEGOTIATION_INFO_SCSV;
    CHECK([offered[first] intValue] == TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    CHECK([offered[first + 1] intValue] == TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    CHECK([[NSSet setWithArray:offered] count] == offered.count);

    // One that both have, but not in the version that they agree on: macOS takes it nevertheless
    CHECK(handshake_with(TLS_RSA_WITH_AES_128_GCM_SHA256, kTLSProtocol12, kTLSProtocol11) == errSSLNegotiation);
    // SHA-256 is for TLS 1.2 as well, but a client offers it always
    CHECK(handshake_with(0, kTLSProtocol12, kTLSProtocol1) == errSecSuccess);
    CHECK(suite_of(client) == TLS_RSA_WITH_AES_128_CBC_SHA && suite_of(server) == TLS_RSA_WITH_AES_128_CBC_SHA);
    CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));

    size_t supported = 0, enabled = 0;
    make_sides();
    SSLGetNumberSupportedCiphers(client->context, &supported);
    SSLCipherSuite suites[100];
    CHECK(supported == 72 && SSLGetSupportedCiphers(client->context, suites, &supported) == errSecSuccess && supported == 72);
    CHECK(suites[71] == SSL_RSA_WITH_NULL_MD5);
    supported = 71;
    CHECK(SSLGetSupportedCiphers(client->context, suites, &supported) == errSSLBufferOverflow);
    CHECK(SSLGetNumberEnabledCiphers(client->context, &enabled) == errSecSuccess && enabled == 72 && [enabled_suites(client->context) count] == 72);
    return 0;
  }
}

/** There a server never answers, so that the client knows of no protocol. */
API int tls_chosen_protocol() {
  @autoreleasepool {
    make_sides();
    set_protocols(client, @[@"h2", @"http/1.1"]);
    set_protocols(server, @[@"spdy/3", @"http/1.1", @"h2"]);
    CHECK(handshake() == errSecSuccess);
    CHECK([extension_of(server, 16) isEqual:data_of("\0\11\10http/1.1", 11)]); // the first of the server that both have
    CHECK([protocols_of(client) isEqual:@[@"http/1.1"]] && [protocols_of(server) isEqual:(@[@"h2", @"http/1.1"])]);
    CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));

    make_sides();
    set_protocols(client, @[@"h2"]);
    set_protocols(server, @[@"spdy/3"]);
    CHECK(handshake() == errSecSuccess && !extension_of(server, 16) && !protocols_of(client));

    // With datagrams a server first has the client say hello again, with a cookie
    const size_t sizes[] = {1400, 100}; // with the last one a hello takes two of them
    for (int i = 0; i < 2; i++) {
      make_sides_of(kSSLDatagramType);
      SSLSetDatagramHelloCookie(server->context, "cookie", 6);
      CHECK(SSLSetMaxDatagramRecordSize(client->context, sizes[i]) == errSecSuccess && SSLSetMaxDatagramRecordSize(server->context, sizes[i]) == errSecSuccess);
      SSLSetPeerDomainName(client->context, "www.unidbg.test", 15);
      set_protocols(client, @[@"h2", @"http/1.1"]);
      set_protocols(server, @[@"http/1.1"]);
      CHECK(handshake() == errSecSuccess);
      CHECK([protocols_of(client) isEqual:@[@"http/1.1"]] && [protocols_of(server) isEqual:(@[@"h2", @"http/1.1"])]);
      size_t length = 0;
      CHECK(SSLCopyRequestedPeerNameLength(server->context, &length) == errSecSuccess && length == 16);
      CHECK(transfer(client, server, "to the server") && transfer(server, client, "to the client"));
    }

    // There a name of more than 31 bytes is left out, one without any goes to the server
    make_sides();
    NSString *name = [@"" stringByPaddingToLength:255 withString:@"a" startingAtIndex:0];
    CHECK(set_protocols(client, @[[name substringFromIndex:1]]) == errSecSuccess && set_protocols(client, @[name]) == errSecParam);
    CHECK(set_protocols(client, @[@""]) == errSecParam && set_protocols(client, @[@"\u00e9"]) == errSecParam);
    CHECK(SSLHandshake(client->context) == errSSLWouldBlock && [extension_of(client, 16) length] == 257);
    CHECK(ANSWER("\0\x10\0\5\0\3\3h2") == errSSLProtocol); // no protocol has this length
    return 0;
  }
}

/** There SSLHandshake returns 0 after the first two errors, and goes on after the others. */
API int tls_errors() {
  @autoreleasepool {
    const struct { OSStatus status; const char *alert; OSStatus of_server; } errors[] = {
      {errSecCertificateExpired, "2 45", errSSLPeerCertExpired},
      {errSecCertificateRevoked, "2 44", errSSLPeerCertRevoked},
      {errSSLXCertChainInvalid, "2 46", errSSLPeerCertUnknown},
    };
    for (int i = 0; i < 3; i++) {
      make_sides();
      CHECK(begin_handshake() == errSSLServerAuthCompleted);
      CHECK(SSLSetError(client->context, errors[i].status) == errSecSuccess);
      SSLSessionState state;
      CHECK(SSLGetSessionState(client->context, &state) == errSecSuccess && state == kSSLAborted);
      CHECK([alerts_of(client) isEqual:@[@(errors[i].alert)]]);
      CHECK(SSLHandshake(client->context) == errSSLClosedAbort && SSLHandshake(server->context) == errors[i].of_server);
      CHECK(SSLReHandshake(client->context) == errSSLClosedAbort);
    }
    make_sides();
    CHECK(begin_handshake() == errSSLServerAuthCompleted && SSLSetError(client->context, errSecSuccess) == errSecSuccess && handshake() == errSecSuccess);
    return 0;
  }
}

/** There both sides refuse it, except when a new option allows it. */
API int tls_handshake_again() {
  @autoreleasepool {
    make_sides();
    CHECK(SSLReHandshake(client->context) == errSecSuccess && SSLReHandshake(server->context) == errSSLIllegalParam);
    set_protocols(client, @[@"h2"]);
    set_protocols(server, @[@"h2"]);
    CHECK(begin_handshake() == errSSLServerAuthCompleted && SSLReHandshake(client->context) == errSecBadReq);
    CHECK(handshake() == errSecSuccess && [protocols_of(client) isEqual:@[@"h2"]]);
    NSUInteger sent = client->sent.length;
    CHECK(SSLReHandshake(server->context) == errSecUnimplemented && SSLReHandshake(client->context) == errSecSuccess);
    SSLSessionState state;
    CHECK(SSLGetSessionState(client->context, &state) == errSecSuccess && state == kSSLHandshake);
    CHECK(SSLHandshake(client->context) == errSSLWouldBlock && client->sent.length > sent && !protocols_of(client));
    SSLClose(client->context);
    CHECK(SSLReHandshake(client->context) == errSSLClosedGraceful);
    return 0;
  }
}

#pragma mark Credentials

static NSError *last_error;
static NSArray *last_credentials;

static NSString *failure(dispatch_semaphore_t done) {
  if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC))) {
    return @"nothing was called";
  }
  return last_error ? [NSString stringWithFormat:@"%@ %ld %@", last_error.domain, (long) last_error.code, last_error.userInfo[@"NSDescription"] ?: last_error.localizedDescription] : nil;
}

static NSString *add_credential(NSString *domain, NSString *account, NSString *password) {
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  SecAddSharedWebCredential((__bridge CFStringRef) domain, (__bridge CFStringRef) account, (__bridge CFStringRef) password, ^(CFErrorRef error) {
    last_error = ID(error);
    dispatch_semaphore_signal(done);
  });
  return failure(done);
}

static NSString *request_credential(NSString *domain, NSString *account) {
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  last_credentials = nil;
  SecRequestSharedWebCredential((__bridge CFStringRef) domain, (__bridge CFStringRef) account, ^(CFArrayRef credentials, CFErrorRef error) {
    last_credentials = ID(credentials);
    last_error = ID(error);
    dispatch_semaphore_signal(done);
  });
  return failure(done);
}

#define PARAMETER @"NSOSStatusErrorDomain -50 "

/** @param entitled whether the app has an entitlement for shared.unidbg.test */
API int shared_credentials(int entitled) {
  @autoreleasepool {
    CHECK([add_credential(nil, @"me", @"secret") isEqual:PARAMETER "fqdn or account was not of type CFString, or not provided"]);
    CHECK([add_credential(@"", @"me", @"secret") isEqual:PARAMETER "fqdn or account was not of type CFString, or not provided"]);
    CHECK([add_credential(@"shared.unidbg.test", nil, @"secret") isEqual:PARAMETER "fqdn or account was not of type CFString, or not provided"]);
    CHECK([request_credential(@"", nil) isEqual:PARAMETER "fqdn was empty or not a CFString"]);
    CHECK([request_credential(@"shared.unidbg.test", @"") isEqual:PARAMETER "account was empty or not a CFString"]);

    NSString *missing = @"NSOSStatusErrorDomain -34018 other.unidbg.test not found in com.apple.developer.associated-domains entitlement";
    CHECK([add_credential(@"other.unidbg.test", @"me", @"secret") isEqual:missing] && [request_credential(@"other.unidbg.test", nil) isEqual:missing]);
    if (entitled) {
      CHECK([add_credential(@"shared.unidbg.test", @"me", @"secret") isEqual:@"NSOSStatusErrorDomain -128 User canceled the operation."]);
      CHECK(!add_credential(@"shared.unidbg.test:8443", @"me", nil)); // there is none to remove
      CHECK([request_credential(@"shared.unidbg.test", @"me") isEqual:@"NSOSStatusErrorDomain -25300 no matching items found"]);
      CHECK([request_credential(nil, nil) isEqual:@"NSOSStatusErrorDomain -25300 no matching items found"]);
    } else {
      CHECK([request_credential(nil, nil) isEqual:PARAMETER "fqdn was NULL, and no associated domains found"]);
    }
    CHECK([last_credentials isEqual:@[]]);

    NSMutableSet *passwords = [NSMutableSet set];
    for (int i = 0; i < 100; i++) {
      NSString *password = CFBridgingRelease(SecCreateSharedWebCredentialPassword());
      CHECK([password rangeOfString:@"^([a-km-zA-HJ-NP-Z3-9]{3}-){3}[a-km-zA-HJ-NP-Z3-9]{3}$" options:NSRegularExpressionSearch].length == 15);
      for (NSString *set in @[@"[a-z]", @"[A-Z]", @"[3-9]"]) {
        CHECK([password rangeOfString:set options:NSRegularExpressionSearch].length);
      }
      [passwords addObject:password];
    }
    CHECK(passwords.count == 100);
    return 0;
  }
}
