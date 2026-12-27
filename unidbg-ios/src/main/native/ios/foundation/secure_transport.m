#import "security.h"

// What newer systems added to SecureTransport, which they build on coreTLS. That of iOS 7.1 knows no extension of TLS but
// those that it needs itself. So ../repairs/Security.s lets it call made_message and read_message.

#pragma mark Inside Security of iOS 7.1.2

typedef struct {
  size_t length;
  uint8_t *data; // of malloc
} Buffer; // SSLBuffer

typedef struct {
  uint32_t type, version;
  Buffer contents; // with the header of the message
} Record; // SSLRecord

typedef struct {
  uint32_t type;
  Buffer contents; // without a header
} Message; // SSLHandshakeMsg

#define LIBRARY ((char *) SSLHandshake - 0x1daa4)
#define FIELD(context, type, offset) (*(type *) ((char *) (context) + (offset)))
#define IS_DATAGRAM(context) FIELD(context, bool, 72)
#define IS_CLIENT(context) (FIELD(context, uint32_t, 76) == kSSLClientSide)
#define EXTENSIONS(context) FIELD(context, Extensions *, 0x520)

static OSStatus fatal_alert(int alert, SSLContextRef context) {
  return ((OSStatus (*)(int, SSLContextRef)) (LIBRARY + 0x15594))(alert, context);
}

static OSStatus advance_handshake(int processed, SSLContextRef context) {
  return ((OSStatus (*)(int, SSLContextRef)) (LIBRARY + 0x18c54))(processed, context);
}

static OSStatus send_records(SSLContextRef context) {
  return ((OSStatus (*)(SSLContextRef)) (LIBRARY + 0x1ce90))(context);
}

enum { HANDSHAKE = 22 }; // type of a record
enum { HELLO_REQUEST = 0, CLIENT_HELLO = 1, SERVER_HELLO = 2 }; // type of a message
enum { SERVER_NAME = 0, APPLICATION_PROTOCOLS = 16 }; // type of an extension
enum { CERTIFICATE_REVOKED = 44, CERTIFICATE_EXPIRED = 45, CERTIFICATE_UNKNOWN = 46, ILLEGAL_PARAMETER = 47 }; // alert

#pragma mark Extensions

/** What a context has of the extensions. Protocols are as in a message: each with its length before it. */
@interface Extensions : NSObject
@property (retain) NSData *protocols, *peerProtocols;
@property (retain) NSData *requestedName;
@end

@implementation Extensions
- (void)dealloc {
  [_protocols release];
  [_peerProtocols release];
  [_requestedName release];
  [super dealloc];
}
@end

static Extensions *extensions_of(SSLContextRef context) {
  if (!EXTENSIONS(context)) {
    EXTENSIONS(context) = [[Extensions alloc] init];
  }
  return EXTENSIONS(context);
}

/** What is left of something that the other side has sent. Behind its end there are zeros. */
typedef struct {
  const uint8_t *next, *end;
} Reader;

static uint32_t read_number(Reader *reader, int size) {
  if (reader->end - reader->next < size) {
    reader->next = reader->end;
    return 0;
  }
  uint32_t number = 0;
  while (size--) {
    number = number << 8 | *reader->next++;
  }
  return number;
}

/** @param size of the length before it */
static Reader read_block(Reader *reader, int size) {
  uint32_t length = read_number(reader, size);
  Reader block = {reader->next, reader->next + MIN(length, reader->end - reader->next)};
  reader->next = block.end;
  return block;
}

static NSData *rest_of(Reader reader) {
  return [NSData dataWithBytes:reader.next length:reader.end - reader.next];
}

/** Goes over what is before the extensions of a hello. */
static Reader begin_hello(const uint8_t *contents, const uint8_t *end, BOOL client, BOOL datagram) {
  Reader reader = {contents + 2 + 32, end}; // the version and the random bytes
  read_block(&reader, 1); // id of the session
  if (client) {
    if (datagram) {
      read_block(&reader, 1); // cookie
    }
    read_block(&reader, 2); // cipher suites
    read_block(&reader, 1); // compression
  } else {
    read_number(&reader, 3);
  }
  return reader;
}

static BOOL find_extension(Reader hello, int type, Reader *extension) {
  Reader extensions = read_block(&hello, 2);
  while (extensions.next < extensions.end) {
    int found = read_number(&extensions, 2);
    *extension = read_block(&extensions, 2);
    if (found == type) {
      return YES;
    }
  }
  return NO;
}

/** @return nil when the names do not fill it, or one is empty */
static NSArray *names_of(NSData *protocols) {
  NSMutableArray *names = [NSMutableArray array];
  Reader reader = {protocols.bytes, protocols.bytes + protocols.length};
  while (reader.next < reader.end) {
    uint8_t length = *reader.next;
    NSData *name = rest_of(read_block(&reader, 1));
    if (!length || name.length != length) {
      return nil;
    }
    [names addObject:name];
  }
  return names;
}

static void write_number(uint8_t *data, int size, size_t number) {
  while (size--) {
    data[size] = number;
    number >>= 8;
  }
}

/** Adds the extension with these protocols to the end of a hello, which may have no extensions yet. */
static void add_protocols(Buffer *message, NSData *protocols, BOOL client, BOOL datagram) {
  size_t header = datagram ? 12 : 4, length = message->length;
  Reader hello = begin_hello(message->data + header, message->data + length, client, datagram);
  size_t position = hello.next - message->data, others = read_block(&hello, 2).end - message->data - position;
  size_t added = 6 + protocols.length + (others ? 0 : 2);
  message->data = realloc(message->data, length + added);
  message->length = length + added;
  write_number(message->data + position, 2, length + added - position - 2);

  uint8_t *extension = message->data + length + (others ? 0 : 2);
  write_number(extension, 2, APPLICATION_PROTOCOLS);
  write_number(extension + 2, 2, protocols.length + 2);
  write_number(extension + 4, 2, protocols.length);
  memcpy(extension + 6, protocols.bytes, protocols.length);

  write_number(message->data + 1, 3, message->length - header);
  if (datagram) {
    write_number(message->data + 9, 3, message->length - header); // it is one fragment
  }
}

/** A server takes the first of its protocols that the client has as well. That of macOS 27 never answers. */
static NSData *choose_protocol(Extensions *extensions) {
  NSArray *offered = names_of(extensions.peerProtocols);
  for (NSData *name in names_of(extensions.protocols)) {
    if ([offered containsObject:name]) {
      uint8_t length = name.length;
      NSMutableData *chosen = [NSMutableData dataWithBytes:&length length:1];
      [chosen appendData:name];
      return chosen;
    }
  }
  return nil;
}

/** Gets each message that is sent, before it goes into the digest of the handshake. */
static OSStatus made_message(Record *record, SSLContextRef context) {
  Extensions *extensions = EXTENSIONS(context);
  if (!extensions.protocols || record->type != HANDSHAKE) {
    return errSecSuccess;
  }
  @autoreleasepool {
    BOOL datagram = IS_DATAGRAM(context);
    uint8_t *data = record->contents.data;
    if (data[0] == CLIENT_HELLO && data[datagram ? 12 : 4] >= 3 && data[datagram ? 13 : 5] >= 1) { // SSL 3 has no extensions
      extensions.peerProtocols = nil;
      add_protocols(&record->contents, extensions.protocols, YES, datagram);
    } else if (data[0] == SERVER_HELLO) {
      NSData *chosen = choose_protocol(extensions);
      if (chosen) {
        add_protocols(&record->contents, chosen, NO, datagram);
      }
    }
  }
  return errSecSuccess;
}

static OSStatus read_protocols(Reader extension, SSLContextRef context) {
  Reader protocols = read_block(&extension, 2);
  NSData *data = rest_of(protocols);
  BOOL asked = !IS_CLIENT(context) || EXTENSIONS(context).protocols;
  if (!asked || !data.length || extension.next != extension.end || !names_of(data)) {
    fatal_alert(ILLEGAL_PARAMETER, context);
    return errSSLProtocol;
  }
  extensions_of(context).peerProtocols = data;
  return errSecSuccess;
}

/** Gets each message that was read and is right for iOS 7.1. */
static OSStatus read_message(const Message *message, SSLContextRef context) {
  if (message->type != CLIENT_HELLO && message->type != SERVER_HELLO) {
    return errSecSuccess;
  }
  @autoreleasepool {
    BOOL client = message->type == CLIENT_HELLO;
    const uint8_t *contents = message->contents.data;
    Reader hello = begin_hello(contents, contents + message->contents.length, client, IS_DATAGRAM(context)), extension;
    if (client && find_extension(hello, SERVER_NAME, &extension)) {
      Reader names = read_block(&extension, 2);
      read_number(&names, 1); // a host name, there is no other type
      NSMutableData *name = [[rest_of(read_block(&names, 2)) mutableCopy] autorelease];
      [name increaseLengthBy:1]; // it ends with a zero, which counts
      extensions_of(context).requestedName = name;
    }
    return find_extension(hello, APPLICATION_PROTOCOLS, &extension) ? read_protocols(extension, context) : errSecSuccess;
  }
}

__attribute__((constructor)) static void set_functions() {
  void **functions = (void **) (LIBRARY + 0x67000);
  functions[0] = made_message;
  functions[1] = read_message;
}

OSStatus SSLSetALPNProtocols(SSLContextRef context, CFArrayRef protocols) {
  if (!context || !protocols || !CFArrayGetCount(protocols)) {
    return errSecParam;
  }
  NSMutableData *data = [NSMutableData data];
  for (NSString *protocol in (NSArray *) protocols) {
    NSData *name = [protocol dataUsingEncoding:NSASCIIStringEncoding];
    uint8_t length = name.length;
    [data appendBytes:&length length:1];
    [data appendData:name];
  }
  if (data.length > UINT8_MAX || !names_of(data)) {
    return errSecParam;
  }
  extensions_of(context).protocols = data;
  return errSecSuccess;
}

OSStatus SSLCopyALPNProtocols(SSLContextRef context, CFArrayRef *protocols) {
  if (!context || !protocols) {
    return errSecParam;
  }
  *protocols = NULL;
  NSData *data = EXTENSIONS(context).peerProtocols;
  if (!data) {
    return errSecParam;
  }
  NSMutableArray *names = [[NSMutableArray alloc] init];
  for (NSData *name in names_of(data)) {
    [names addObject:[[[NSString alloc] initWithData:name encoding:NSISOLatin1StringEncoding] autorelease]];
  }
  *protocols = (CFArrayRef) names;
  return errSecSuccess;
}

OSStatus SSLCopyRequestedPeerNameLength(SSLContextRef context, size_t *length) {
  if (!context) {
    return errSecParam;
  }
  *length = EXTENSIONS(context).requestedName.length;
  return errSecSuccess;
}

OSStatus SSLCopyRequestedPeerName(SSLContextRef context, char *name, size_t *length) {
  if (!context) {
    return errSecParam;
  }
  NSData *requested = EXTENSIONS(context).requestedName;
  if (*length < requested.length) {
    return errSSLBufferOverflow;
  }
  memcpy(name, requested.bytes, requested.length);
  *length = requested.length;
  return errSecSuccess;
}

#pragma mark Settings

/** Here it changes nothing: SecureTransport of iOS 7.1 resumes a session by its id only. */
OSStatus SSLSetSessionTicketsEnabled(SSLContextRef context, Boolean enabled) {
  return context ? errSecSuccess : errSecParam;
}

/** Here it changes nothing: a server need not send the response. */
OSStatus SSLSetOCSPResponse(SSLContextRef context, CFDataRef response) {
  return context && response ? errSecSuccess : errSecParam;
}

enum { RSA = 1, TRIPLE_DES = 2, DHE = 4, ANONYMOUS = 8, ECDHE = 16 };

// In the order of macOS 27, with what a configuration must allow for each
static const struct { SSLCipherSuite suite; int needs; } suites[] = {
  {TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, ECDHE},
  {TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ECDHE},
  {TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, ECDHE},
  {TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ECDHE},
  {TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, ECDHE},
  {TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, ECDHE},
  {TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA, ECDHE | TRIPLE_DES},
  {TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, ECDHE},
  {TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ECDHE},
  {TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, ECDHE},
  {TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, ECDHE},
  {TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, ECDHE},
  {TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ECDHE},
  {TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ECDHE | TRIPLE_DES},
  {TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, DHE},
  {TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, DHE},
  {TLS_DHE_RSA_WITH_AES_256_CBC_SHA256, DHE},
  {TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, DHE},
  {TLS_DHE_RSA_WITH_AES_256_CBC_SHA, DHE},
  {TLS_DHE_RSA_WITH_AES_128_CBC_SHA, DHE},
  {SSL_DHE_RSA_WITH_3DES_EDE_CBC_SHA, DHE | TRIPLE_DES},
  {TLS_RSA_WITH_AES_256_GCM_SHA384, RSA},
  {TLS_RSA_WITH_AES_128_GCM_SHA256, RSA},
  {TLS_RSA_WITH_AES_256_CBC_SHA256, RSA},
  {TLS_RSA_WITH_AES_128_CBC_SHA256, RSA},
  {TLS_RSA_WITH_AES_256_CBC_SHA, RSA},
  {TLS_RSA_WITH_AES_128_CBC_SHA, RSA},
  {SSL_RSA_WITH_3DES_EDE_CBC_SHA, RSA | TRIPLE_DES},
  {TLS_ECDH_anon_WITH_AES_256_CBC_SHA, ANONYMOUS | ECDHE},
  {TLS_ECDH_anon_WITH_AES_128_CBC_SHA, ANONYMOUS | ECDHE},
  {TLS_DH_anon_WITH_AES_256_CBC_SHA256, ANONYMOUS},
  {TLS_DH_anon_WITH_AES_256_CBC_SHA, ANONYMOUS},
  {TLS_DH_anon_WITH_AES_128_CBC_SHA256, ANONYMOUS},
  {TLS_DH_anon_WITH_AES_128_CBC_SHA, ANONYMOUS},
};

OSStatus SSLSetSessionConfig(SSLContextRef context, CFStringRef config) {
  const struct { CFStringRef name; int allows; SSLProtocol min, max; } configurations[] = {
    {kSSLSessionConfig_default, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol12},
    {kSSLSessionConfig_ATSv1, 0, kTLSProtocol12, kTLSProtocol12},
    {kSSLSessionConfig_ATSv1_noPFS, RSA, kTLSProtocol12, kTLSProtocol12},
    {kSSLSessionConfig_standard, RSA, kTLSProtocol1, kTLSProtocol12},
    {kSSLSessionConfig_RC4_fallback, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol12},
    {kSSLSessionConfig_3DES_fallback, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol12},
    {kSSLSessionConfig_TLSv1_fallback, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol1},
    {kSSLSessionConfig_TLSv1_RC4_fallback, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol1},
    {kSSLSessionConfig_TLSv1_3DES_fallback, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol1},
    {kSSLSessionConfig_legacy, RSA | TRIPLE_DES, kTLSProtocol1, kTLSProtocol12},
    {kSSLSessionConfig_legacy_DHE, RSA | TRIPLE_DES | DHE, kTLSProtocol1, kTLSProtocol12},
    {kSSLSessionConfig_anonymous, ANONYMOUS, kTLSProtocol12, kTLSProtocol12},
  };
  SSLCipherSuite enabled[sizeof suites / sizeof *suites];
  size_t count = 0;
  for (int i = 0; i < sizeof configurations / sizeof *configurations; i++) {
    if (!CFEqual(config, configurations[i].name)) {
      continue;
    }
    int allows = configurations[i].allows | (IS_CLIENT(context) ? ECDHE : 0); // a server of iOS 7.1 cannot
    for (int j = 0; j < sizeof suites / sizeof *suites; j++) {
      if (!(suites[j].needs & ~allows) && (allows & ANONYMOUS) == (suites[j].needs & ANONYMOUS)) {
        enabled[count++] = suites[j].suite;
      }
    }
    if (!IS_DATAGRAM(context)) {
      SSLSetProtocolVersionMin(context, configurations[i].min);
      SSLSetProtocolVersionMax(context, configurations[i].max);
    }
    return SSLSetEnabledCiphers(context, enabled, count); // it leaves out those with GCM, which iOS 7.1 does not know
  }
  return errSecParam;
}

#pragma mark State

/**
 * Tells the other side why the handshake ends. A device does so when SSLHandshake is called again, which then has no error,
 * and goes on as if nothing had been set for all but two of the errors.
 */
OSStatus SSLSetError(SSLContextRef context, OSStatus status) {
  if (status == errSecSuccess) {
    return errSecSuccess;
  }
  int alert = status == errSecCertificateExpired ? CERTIFICATE_EXPIRED
      : status == errSecCertificateRevoked ? CERTIFICATE_REVOKED : CERTIFICATE_UNKNOWN;
  fatal_alert(alert, context);
  return send_records(context);
}

OSStatus SSLReHandshake(SSLContextRef context) {
  SSLSessionState state;
  OSStatus status = SSLGetSessionState(context, &state);
  if (status) {
    return status;
  }
  switch (state) {
    case kSSLClosed:
      return errSSLClosedGraceful;
    case kSSLAborted:
      return errSSLClosedAbort;
    case kSSLHandshake:
      return errSecBadReq;
    case kSSLIdle:
      return IS_CLIENT(context) ? errSecSuccess : errSSLIllegalParam; // SSLHandshake begins it
    case kSSLConnected:
      // A server of iOS 7.1 cannot ask for it
      return IS_CLIENT(context) ? advance_handshake(HELLO_REQUEST, context) : errSecUnimplemented;
  }
}
