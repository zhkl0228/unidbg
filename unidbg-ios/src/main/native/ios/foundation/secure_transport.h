#include <Security/SecureTransport.h>

// Inside SecureTransport of iOS 7.1.2, see ../repairs/Security.s

typedef struct {
  size_t length;
  uint8_t *data; // of malloc
} Buffer; // SSLBuffer

typedef struct {
  uint32_t type, version;
  Buffer contents; // with the header of the message
} Record; // SSLRecord

#define LIBRARY ((char *) SSLHandshake - 0x1daa4)
#define FIELD(context, type, offset) (*(type *) ((char *) (context) + (offset)))
#define IS_DATAGRAM(context) FIELD(context, bool, 72)
#define IS_CLIENT(context) (FIELD(context, uint32_t, 76) == kSSLClientSide)

/** What the library calls, NULL without this library. */
#define FUNCTIONS ((void **) (LIBRARY + 0x67000))
enum { MADE_MESSAGE, READ_MESSAGE, OFFER_SUITES, CHOOSE_SUITE };
