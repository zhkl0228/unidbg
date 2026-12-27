#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonCryptoError.h>
#include <malloc/malloc.h>
#include <sys/sysctl.h>

int getentropy(void *buffer, size_t size) {
  if (size > 256) {
    errno = EINVAL;
    return -1;
  }
  arc4random_buf(buffer, size);
  return 0;
}

void *aligned_alloc(size_t alignment, size_t size) {
  void *memory = NULL;
  int error = alignment && size % alignment == 0 ? posix_memalign(&memory, alignment, size) : EINVAL;
  if (error) {
    errno = error;
    return NULL;
  }
  return memory;
}

CCCryptorStatus CCRandomGenerateBytes(void *bytes, size_t count) {
  if (count && !bytes) {
    return kCCParamError;
  }
  arc4random_buf(bytes, count);
  return kCCSuccess;
}

int timingsafe_bcmp(const void *a, const void *b, size_t size) {
  unsigned char difference = 0;
  for (size_t i = 0; i < size; i++) {
    difference |= ((const unsigned char *) a)[i] ^ ((const unsigned char *) b)[i];
  }
  return difference != 0;
}

// The functions that a compiler takes for those without a type since iOS 17. The type only decides where the memory is

#undef malloc
#undef calloc
#undef realloc

void *malloc_type_malloc(size_t size, malloc_type_id_t type) {
  return malloc(size);
}

void *malloc_type_calloc(size_t count, size_t size, malloc_type_id_t type) {
  return calloc(count, size);
}

void malloc_type_free(void *memory, malloc_type_id_t type) {
  free(memory);
}

void *malloc_type_realloc(void *memory, size_t size, malloc_type_id_t type) {
  return realloc(memory, size);
}

void *malloc_type_valloc(size_t size, malloc_type_id_t type) {
  return valloc(size);
}

void *malloc_type_aligned_alloc(size_t alignment, size_t size, malloc_type_id_t type) {
  return aligned_alloc(alignment, size);
}

int malloc_type_posix_memalign(void **memory, size_t alignment, size_t size, malloc_type_id_t type) {
  return posix_memalign(memory, alignment, size);
}

void *malloc_type_zone_malloc(malloc_zone_t *zone, size_t size, malloc_type_id_t type) {
  return malloc_zone_malloc(zone, size);
}

void *malloc_type_zone_calloc(malloc_zone_t *zone, size_t count, size_t size, malloc_type_id_t type) {
  return malloc_zone_calloc(zone, count, size);
}

void malloc_type_zone_free(malloc_zone_t *zone, void *memory, malloc_type_id_t type) {
  malloc_zone_free(zone, memory);
}

void *malloc_type_zone_realloc(malloc_zone_t *zone, void *memory, size_t size, malloc_type_id_t type) {
  return malloc_zone_realloc(zone, memory, size);
}

void *malloc_type_zone_valloc(malloc_zone_t *zone, size_t size, malloc_type_id_t type) {
  return malloc_zone_valloc(zone, size);
}

void *malloc_type_zone_memalign(malloc_zone_t *zone, size_t alignment, size_t size, malloc_type_id_t type) {
  return malloc_zone_memalign(zone, alignment, size);
}

void *malloc_zone_malloc_with_options(malloc_zone_t *zone, size_t alignment, size_t size, malloc_zone_malloc_options_t options) {
  if (!zone) {
    zone = malloc_default_zone();
  }
  void *memory = alignment ? malloc_zone_memalign(zone, alignment, size) : malloc_zone_malloc(zone, size);
  return memory && options & MALLOC_ZONE_MALLOC_OPTION_CLEAR ? memset(memory, 0, size) : memory;
}

void *malloc_type_zone_malloc_with_options(malloc_zone_t *zone, size_t alignment, size_t size, malloc_type_id_t type, malloc_zone_malloc_options_t options) {
  return malloc_zone_malloc_with_options(zone, alignment, size, options);
}

/** What the process may still use before the system ends it, of which an app has about half of the memory. */
size_t os_proc_available_memory(void) {
  uint64_t memory;
  size_t size = sizeof(memory);
  sysctlbyname("hw.memsize", &memory, &size, NULL, 0);
  return memory / 2;
}
