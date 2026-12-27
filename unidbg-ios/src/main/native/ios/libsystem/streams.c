#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <wchar.h>

// The streams of iOS 11 over memory

struct memory {
  char *bytes;
  size_t size;
  size_t length; // how much of it is the content
  size_t offset;
  bool own;
  bool binary; // does not end the content with 0
};

static int read_memory(void *cookie, char *buffer, int size) {
  struct memory *memory = cookie;
  if (memory->offset >= memory->length) {
    return 0;
  }
  size_t count = MIN((size_t) size, memory->length - memory->offset);
  memcpy(buffer, memory->bytes + memory->offset, count);
  memory->offset += count;
  return (int) count;
}

static int write_memory(void *cookie, const char *buffer, int size) {
  struct memory *memory = cookie;
  size_t count = MIN((size_t) size, memory->size - memory->offset);
  if (count == 0 && size > 0) {
    errno = ENOSPC;
    return -1;
  }
  memcpy(memory->bytes + memory->offset, buffer, count);
  memory->offset += count;
  if (memory->offset > memory->length) {
    memory->length = memory->offset;
    if (!memory->binary && memory->length < memory->size) {
      memory->bytes[memory->length] = 0;
    }
  }
  return (int) count;
}

static fpos_t seek_memory(void *cookie, fpos_t offset, int whence) {
  struct memory *memory = cookie;
  fpos_t start = whence == SEEK_SET ? 0 : (fpos_t) (whence == SEEK_CUR ? memory->offset : memory->length);
  fpos_t end = (fpos_t) (whence == SEEK_END ? memory->length : memory->size);
  if (offset < -start || offset > end - start) {
    errno = EINVAL;
    return -1;
  }
  memory->offset = (size_t) (start + offset);
  return start + offset;
}

static int close_memory(void *cookie) {
  struct memory *memory = cookie;
  if (memory->own) {
    free(memory->bytes);
  }
  free(memory);
  return 0;
}

#define APPENDS 0x0100 // __SAPP of stdio: each write goes to the end

FILE *fmemopen(void *restrict bytes, size_t size, const char *restrict mode) {
  bool update = strchr(mode, '+') != NULL;
  if (size == 0 || !strchr("rwa", mode[0]) || !mode[0] || (!bytes && !update)) {
    errno = EINVAL;
    return NULL;
  }
  struct memory *memory = calloc(1, sizeof(*memory));
  if (!memory) {
    return NULL;
  }
  memory->own = !bytes;
  memory->bytes = bytes ? bytes : calloc(1, size);
  memory->size = size;
  memory->binary = strchr(mode, 'b') != NULL;
  if (!memory->bytes) {
    free(memory);
    return NULL;
  }
  if (mode[0] == 'r') {
    memory->length = size;
  } else if (mode[0] == 'a') {
    memory->length = memory->offset = strnlen(memory->bytes, size);
  } else {
    memory->bytes[0] = 0;
  }
  FILE *file = funopen(memory, mode[0] == 'r' || update ? read_memory : NULL, mode[0] != 'r' || update ? write_memory : NULL, seek_memory, close_memory);
  if (!file) {
    close_memory(memory);
    return NULL;
  }
  if (mode[0] == 'a') {
    file->_flags |= APPENDS;
  }
  setvbuf(file, NULL, _IONBF, 0); // a write beyond the end has to tell at once how much it wrote
  return file;
}

// Streams that write to memory which grows. The caller gets the memory and the length with each flush, in characters for a wide stream

struct growing {
  char *bytes;
  wchar_t *characters; // that of a wide stream instead
  void *address; // of the pointer that the caller has
  size_t *size;
  size_t capacity;
  size_t length;
  size_t offset;
  mbstate_t state;
};

static void publish(struct growing *growing) {
  *(void **) growing->address = growing->characters ? (void *) growing->characters : growing->bytes;
  *growing->size = MIN(growing->length, growing->offset);
}

static bool grow(struct growing *growing, size_t length) {
  if (length < growing->capacity) {
    return true;
  }
  size_t width = growing->characters ? sizeof(wchar_t) : 1;
  size_t capacity = MAX(length + 1, growing->capacity * 2);
  char *memory = realloc(growing->characters ? (void *) growing->characters : growing->bytes, capacity * width);
  if (!memory) {
    return false;
  }
  memset(memory + growing->capacity * width, 0, (capacity - growing->capacity) * width);
  if (growing->characters) {
    growing->characters = (wchar_t *) memory;
  } else {
    growing->bytes = memory;
  }
  growing->capacity = capacity;
  publish(growing);
  return true;
}

static int write_growing(void *cookie, const char *buffer, int size) {
  struct growing *growing = cookie;
  if (!grow(growing, growing->offset + (size_t) size)) {
    return -1;
  }
  if (growing->characters) {
    size_t count;
    for (const char *next = buffer, *end = buffer + size; next < end; next += MAX(count, 1)) {
      count = mbrtowc(growing->characters + growing->offset, next, (size_t) (end - next), &growing->state);
      if (count == (size_t) -1) {
        return -1;
      }
      if (count == (size_t) -2) { // the rest of the character comes with the next bytes
        break;
      }
      growing->offset++;
    }
  } else {
    memcpy(growing->bytes + growing->offset, buffer, (size_t) size);
    growing->offset += (size_t) size;
  }
  if (growing->offset > growing->length) {
    growing->length = growing->offset;
    if (growing->characters) {
      growing->characters[growing->length] = 0;
    } else {
      growing->bytes[growing->length] = 0;
    }
  }
  publish(growing);
  return size;
}

static fpos_t seek_growing(void *cookie, fpos_t offset, int whence) {
  struct growing *growing = cookie;
  fpos_t start = whence == SEEK_SET ? 0 : (fpos_t) (whence == SEEK_CUR ? growing->offset : growing->length);
  if (offset < -start) {
    errno = EINVAL;
    return -1;
  }
  if (offset > INT64_MAX - start) {
    errno = EOVERFLOW;
    return -1;
  }
  if (start + offset != (fpos_t) growing->offset) { // else it is ftell(), maybe within a character
    growing->offset = (size_t) (start + offset);
    memset(&growing->state, 0, sizeof(growing->state));
  }
  publish(growing);
  return start + offset;
}

static int close_growing(void *cookie) {
  free(cookie);
  return 0;
}

static FILE *open_growing(void *address, size_t *size, bool wide) {
  if (!address || !size) {
    errno = EINVAL;
    return NULL;
  }
  struct growing *growing = calloc(1, sizeof(*growing));
  void *memory = calloc(1, sizeof(wchar_t));
  FILE *file = growing && memory ? funopen(growing, NULL, write_growing, seek_growing, close_growing) : NULL;
  if (!file) {
    free(memory);
    free(growing);
    return NULL;
  }
  growing->bytes = wide ? NULL : memory;
  growing->characters = wide ? memory : NULL;
  growing->capacity = 1;
  growing->address = address;
  growing->size = size;
  publish(growing);
  fwide(file, wide ? 1 : -1);
  return file;
}

FILE *open_memstream(char **address, size_t *size) {
  return open_growing(address, size, false);
}

FILE *open_wmemstream(wchar_t **address, size_t *size) {
  return open_growing(address, size, true);
}
