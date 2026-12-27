#include "messages.h"
#include <arpa/inet.h>
#include <mach/mach_error.h>
#include <math.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <wchar.h>

// The text of a message of the log: the formats of printf, with an object, with data (%P) and with the way to show a value, as in %{errno}d.
// What is private is shown too, as with a debugger

void *objc_autoreleasePoolPush(void);
void objc_autoreleasePoolPop(void *pool);

enum kind { // of an encoded argument, in the upper half of the first byte
  SCALAR,
  COUNT, // the precision of the next one
  STRING,
  DATA,
  OBJECT,
  WIDE_STRING,
  ERROR,
  MASK // how to hide the next one
};

struct item {
  enum kind kind;
  uint8_t size;
  const uint8_t *value;
};

static struct item next_item(struct arguments *arguments) {
  const uint8_t *encoded = arguments->encoded;
  arguments->encoded += 2 + encoded[1];
  arguments->count--;
  return (struct item) {encoded[0] >> 4, encoded[1], encoded + 2};
}

struct conversion {
  char flags[8];
  int width;
  int precision; // negative for none
  char length[3];
  char type;
};

static bool is_next(const struct arguments *arguments, enum kind kind) {
  return arguments->encoded && arguments->count && *arguments->encoded >> 4 == kind;
}

static int64_t next_integer(const struct conversion *conversion, bool is_signed, struct arguments *arguments) {
  int64_t value = 0;
  size_t size = !conversion->length[0] || conversion->length[0] == 'h' ? sizeof(int) : sizeof(int64_t);
  if (arguments->encoded) {
    struct item item = next_item(arguments);
    size = item.size;
    memcpy(&value, item.value, size);
  } else {
    value = size == sizeof(int) ? va_arg(arguments->list, int) : va_arg(arguments->list, int64_t);
  }
  if (conversion->length[0] == 'h') {
    size = conversion->length[1] == 'h' ? sizeof(char) : sizeof(short);
  }
  int unused = 64 - 8 * (int) size;
  return is_signed ? (int64_t) ((uint64_t) value << unused) >> unused : (int64_t) ((uint64_t) value << unused >> unused);
}

static int next_int(struct arguments *arguments) {
  return (int) next_integer(&(struct conversion) {}, true, arguments);
}

static double next_double(struct arguments *arguments) {
  if (!arguments->encoded) {
    return va_arg(arguments->list, double);
  }
  double value;
  memcpy(&value, next_item(arguments).value, sizeof(value));
  return value;
}

static const void *next_pointer(struct arguments *arguments) {
  if (!arguments->encoded) {
    return va_arg(arguments->list, const void *);
  }
  const void *value;
  memcpy(&value, next_item(arguments).value, sizeof(value));
  return value;
}

// The ways to show a number

static void write_error(FILE *out, int64_t value) {
  fprintf(out, "[%d: %s]", (int) value, value ? strerror((int) value) : "Success");
}

static void write_signal(FILE *out, int64_t value) {
  if (value > 0 && value < NSIG) {
    fprintf(out, "[sig%s: %s]", sys_signame[value], sys_siglist[value]);
  } else {
    fprintf(out, "[%d: Unknown signal]", (int) value);
  }
}

static void write_mach_error(FILE *out, int64_t value) {
  fprintf(out, "[%#x: %s]", (int) value, mach_error_string((mach_error_t) value));
}

static void write_mode(FILE *out, int64_t value) {
  char mode[12];
  strmode((mode_t) value, mode);
  fprintf(out, "%c%.9s", mode[0] == '?' ? '-' : mode[0], mode + 1);
}

static void write_bool(FILE *out, int64_t value) {
  fputs(value ? "true" : "false", out);
}

static void write_objc_bool(FILE *out, int64_t value) {
  fputs(value ? "YES" : "NO", out);
}

static void write_seconds(FILE *out, time_t seconds, const char *fraction) {
  struct tm time;
  char text[40], zone[8];
  localtime_r(&seconds, &time);
  strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &time);
  strftime(zone, sizeof(zone), "%z", &time);
  fprintf(out, "%s%s%s", text, fraction, zone);
}

static void write_time(FILE *out, int64_t value) {
  write_seconds(out, value, "");
}

static void write_amount(FILE *out, int64_t value, int step, const char *const *units) {
  double amount = (double) value;
  while (fabs(amount) >= step) {
    amount /= step;
    units++;
  }
  fprintf(out, fabs(amount) < 999.5 ? "%.3g %s" : "%.0f %s", amount, *units);
}

static void write_bytes(FILE *out, int64_t value) {
  write_amount(out, value, 1000, (const char *[]) {"B", "kB", "MB", "GB", "TB", "PB", "EB"});
}

static void write_binary_bytes(FILE *out, int64_t value) {
  write_amount(out, value, 1024, (const char *[]) {"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"});
}

static void write_bit_rate(FILE *out, int64_t value) {
  write_amount(out, value, 1000, (const char *[]) {"bps", "kbps", "Mbps", "Gbps", "Tbps", "Pbps", "Ebps"});
}

static void write_binary_bit_rate(FILE *out, int64_t value) {
  write_amount(out, value, 1024, (const char *[]) {"bps", "Kibps", "Mibps", "Gibps", "Tibps", "Pibps", "Eibps"});
}

static void write_address(FILE *out, int family, const void *address, in_port_t port) {
  char text[INET6_ADDRSTRLEN];
  fputs(inet_ntop(family, address, text, sizeof(text)), out);
  if (port) {
    fprintf(out, "%c%d", family == AF_INET ? ':' : '.', ntohs(port));
  }
}

static void write_ipv4(FILE *out, int64_t value) {
  write_address(out, AF_INET, &value, 0);
}

// The ways to show data

static void write_uuid(FILE *out, const void *data) {
  uuid_string_t text;
  uuid_unparse_upper(data, text);
  fputs(text, out);
}

static void write_timeval(FILE *out, const void *data) {
  const struct timeval *time = data;
  char fraction[12];
  snprintf(fraction, sizeof(fraction), ".%06d", time->tv_usec);
  write_seconds(out, time->tv_sec, fraction);
}

static void write_timespec(FILE *out, const void *data) {
  const struct timespec *time = data;
  char fraction[12];
  snprintf(fraction, sizeof(fraction), ".%09ld", time->tv_nsec);
  write_seconds(out, time->tv_sec, fraction);
}

static void write_ipv6(FILE *out, const void *data) {
  write_address(out, AF_INET6, data, 0);
}

static void write_socket_address(FILE *out, const void *data) {
  const struct sockaddr *address = data;
  if (address->sa_family == AF_INET) {
    const struct sockaddr_in *ipv4 = data;
    write_address(out, AF_INET, &ipv4->sin_addr, ipv4->sin_port);
  } else if (address->sa_family == AF_INET6) {
    const struct sockaddr_in6 *ipv6 = data;
    write_address(out, AF_INET6, &ipv6->sin6_addr, ipv6->sin6_port);
  } else if (address->sa_family == AF_UNIX) {
    fprintf(out, "AF_UNIX:\"%.*s\"", (int) (address->sa_len - offsetof(struct sockaddr_un, sun_path)), address->sa_data);
  } else {
    fprintf(out, "<a socket address of the family %d>", address->sa_family);
  }
}

struct decoder {
  const char *name;
  void (*write_number)(FILE *out, int64_t value);
  void (*write_data)(FILE *out, const void *data);
};

static const struct decoder decoders[] = {
  {"errno", write_error}, {"darwin.errno", write_error}, {"darwin.signal", write_signal}, {"mach.errno", write_mach_error}, {"darwin.mode", write_mode},
  {"bool", write_bool}, {"BOOL", write_objc_bool}, {"time_t", write_time}, {"bytes", write_bytes}, {"iec-bytes", write_binary_bytes},
  {"bitrate", write_bit_rate}, {"iec-bitrate", write_binary_bit_rate}, {"network:in_addr", write_ipv4},
  {"uuid_t", .write_data = write_uuid}, {"timeval", .write_data = write_timeval}, {"timespec", .write_data = write_timespec},
  {"network:in6_addr", .write_data = write_ipv6}, {"network:sockaddr", .write_data = write_socket_address}
};

/** One that is not known, such as public, private or name=..., has no effect. */
static const struct decoder *find_decoder(const char *names, const char *end) {
  static const struct decoder none = {};
  while (names < end) {
    names += strspn(names, " ,");
    size_t length = strcspn(names, " ,}");
    for (size_t i = 0; i < sizeof(decoders) / sizeof(*decoders); i++) {
      if (strlen(decoders[i].name) == length && memcmp(decoders[i].name, names, length) == 0) {
        return &decoders[i];
      }
    }
    names += length;
  }
  return &none;
}

/** Of UTF-8, whatever the locale is. */
static void write_character(FILE *out, uint32_t character) {
  if (character < 0x80) {
    putc((int) character, out);
    return;
  }
  int following = character < 0x800 ? 1 : character < 0x10000 ? 2 : 3;
  putc((int) (0xff80 >> following & 0xff | character >> 6 * following), out); // which begins with a one for each byte
  while (following--) {
    putc((int) (0x80 | (character >> 6 * following & 0x3f)), out);
  }
}

static char *make_utf8(const wchar_t *string, int precision) {
  char *text;
  size_t size;
  FILE *out = open_memstream(&text, &size);
  for (int i = 0; string[i] && i != precision; i++) {
    write_character(out, (uint32_t) string[i]);
  }
  fclose(out);
  return text;
}

static void write_string(FILE *out, const struct conversion *conversion, const char *string) {
  char format[16];
  snprintf(format, sizeof(format), "%%%s*.*s", conversion->flags);
  fprintf(out, format, conversion->width, string ? conversion->precision : -1, string ? string : "(null)");
}

static void write_object(FILE *out, const struct conversion *conversion, id object) {
  void *pool = objc_autoreleasePoolPush();
  id description = ((id (*)(id, SEL)) objc_msgSend)(object, sel_registerName("description"));
  write_string(out, conversion, ((const char *(*)(id, SEL)) objc_msgSend)(description, sel_registerName("UTF8String")));
  objc_autoreleasePoolPop(pool);
}

static void write_data(FILE *out, const uint8_t *data, int size) {
  putc('\'', out);
  for (int i = 0; data && i < size; i++) {
    fprintf(out, i ? " %02X" : "%02X", data[i]);
  }
  putc('\'', out);
}

/**
 * @param format behind the %
 * @return what follows the conversion
 */
static const char *write_argument(FILE *out, const char *format, struct arguments *arguments) {
  const struct decoder *decoder = &(const struct decoder) {};
  if (*format == '{') {
    const char *end = strchr(format, '}');
    decoder = find_decoder(format + 1, end);
    format = end + 1;
  }
  struct conversion conversion = {.precision = -1};
  size_t flags = strspn(format, "-+ #0'");
  strlcpy(conversion.flags, format, flags + 1);
  format += flags;
  bool hasWidth = *format == '*', hasPrecision = false;
  if (hasWidth) {
    format++;
  } else {
    conversion.width = (int) strtol(format, (char **) &format, 10);
  }
  if (*format == '.') {
    hasPrecision = *++format == '*';
    if (hasPrecision) {
      format++;
    } else {
      conversion.precision = (int) strtol(format, (char **) &format, 10);
    }
  }
  size_t length = strspn(format, "hljztqL");
  strlcpy(conversion.length, format, length + 1);
  format += length;
  conversion.type = *format++;

  if (is_next(arguments, MASK)) {
    next_item(arguments);
  }
  bool isMissing = arguments->encoded && !arguments->count; // Swift encodes no more than 48 for os_log
  if (hasWidth && !isMissing) {
    conversion.width = next_int(arguments);
  }
  if (is_next(arguments, COUNT) || hasPrecision && !isMissing) { // the compiler also makes an argument of a fixed one
    conversion.precision = next_int(arguments);
  }
  bool isDropped = is_next(arguments, SCALAR) && !arguments->encoded[1] && conversion.type != 'm'; // a string, or what is private, of os_trace
  if (isDropped) {
    next_item(arguments);
  }
  if (isDropped || isMissing) {
    fputs("<decode: missing data>", out);
    return format;
  }

  char native[24]; // for the function of the C library
  snprintf(native, sizeof(native), "%%%s*.*%s%c", conversion.flags, strchr("diouxX", conversion.type) ? "ll" : "", conversion.type);
  switch (conversion.type) {
    case 'd':
    case 'i':
    case 'u':
    case 'x':
    case 'X':
    case 'o': {
      int64_t value = next_integer(&conversion, conversion.type == 'd' || conversion.type == 'i', arguments);
      if (decoder->write_number) {
        decoder->write_number(out, value);
      } else {
        fprintf(out, native, conversion.width, conversion.precision, value);
      }
      break;
    }
    case 'e':
    case 'E':
    case 'f':
    case 'F':
    case 'g':
    case 'G':
    case 'a':
    case 'A':
      fprintf(out, native, conversion.width, conversion.precision, next_double(arguments));
      break;
    case 'c':
      if (!conversion.length[0]) {
        int character = next_int(arguments);
        if (decoder->write_number) { // as of a BOOL
          decoder->write_number(out, character);
        } else {
          fprintf(out, native, conversion.width, -1, character);
        }
        break;
      }
    case 'C':
      write_character(out, (uint32_t) next_int(arguments));
      break;
    case 'p':
      fprintf(out, native, conversion.width, -1, next_pointer(arguments));
      break;
    case 's':
    case 'S': {
      const void *string = next_pointer(arguments);
      if (string && (conversion.type == 'S' || conversion.length[0] == 'l')) {
        char *text = make_utf8(string, conversion.precision);
        conversion.precision = -1;
        write_string(out, &conversion, text);
        free(text);
      } else {
        write_string(out, &conversion, string);
      }
      break;
    }
    case '@': {
      id object = (id) next_pointer(arguments);
      conversion.precision = -1;
      if (object) {
        write_object(out, &conversion, object);
      } else {
        write_string(out, &conversion, NULL);
      }
      break;
    }
    case 'P': {
      const void *data = next_pointer(arguments);
      if (data && decoder->write_data) {
        decoder->write_data(out, data);
      } else {
        write_data(out, data, conversion.precision);
      }
      break;
    }
    case 'm':
      if (arguments->encoded) {
        struct item item = next_item(arguments);
        memcpy(&arguments->error, item.value, item.size); // only Swift has it there
      }
      write_string(out, &conversion, strerror(arguments->error));
      break;
    default:
      fprintf(out, "<unknown conversion %%%c>", conversion.type);
  }
  return format;
}

char *make_message(const char *format, struct arguments *arguments) {
  char *text;
  size_t size;
  FILE *out = open_memstream(&text, &size);
  for (;;) {
    size_t plain = strcspn(format, "%");
    fwrite(format, 1, plain, out);
    format += plain;
    if (!*format) {
      fclose(out);
      return text;
    }
    if (*++format == '%') {
      putc(*format++, out);
    } else if (*format) {
      format = write_argument(out, format, arguments);
    }
  }
}
