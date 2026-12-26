#import <CoreFoundation/CoreFoundation.h>
#import <dispatch/dispatch.h>
#import "frameworks.h"

// What it takes to write a class of CoreFoundation

#define PRINT_CALL(format, ...) do { \
  char lr[512]; \
  print_lr(lr, (uintptr_t) __builtin_return_address(0)); \
  fprintf(stderr, "%s " format ", LR=%s\n", __func__, ##__VA_ARGS__, lr); \
} while (0)

#define TRACE(format, ...) do { \
  if (is_debug()) { \
    PRINT_CALL(format, ##__VA_ARGS__); \
  } \
} while (0)

// From the private CFRuntime.h
typedef struct {
  uintptr_t isa;
  uint8_t info[4];
#if __LP64__
  uint32_t retainCount;
#endif
} CFRuntimeBase;

typedef struct {
  CFIndex version;
  const char *className;
  void (*init)(CFTypeRef object);
  CFTypeRef (*copy)(CFAllocatorRef allocator, CFTypeRef object);
  void (*finalize)(CFTypeRef object);
  Boolean (*equal)(CFTypeRef one, CFTypeRef other);
  CFHashCode (*hash)(CFTypeRef object);
  CFStringRef (*copyFormattingDescription)(CFTypeRef object, CFDictionaryRef options);
  CFStringRef (*copyDebugDescription)(CFTypeRef object);
} CFRuntimeClass;

extern CFTypeID _CFRuntimeRegisterClass(const CFRuntimeClass *class);
extern CFTypeRef _CFRuntimeCreateInstance(CFAllocatorRef allocator, CFTypeID type, CFIndex extraBytes, unsigned char *category);

/** Defines the function that gives the type of a class, which is registered when it is asked for first. The rest are fields of CFRuntimeClass. */
#define DEFINE_TYPE(function, name, ...) \
  CFTypeID function() { \
    static const CFRuntimeClass class = {.className = name, ##__VA_ARGS__}; \
    static CFTypeID type; \
    static dispatch_once_t once; \
    dispatch_once(&once, ^{ \
      type = _CFRuntimeRegisterClass(&class); \
    }); \
    return type; \
  }

/** Creates an object whose fields after the CFRuntimeBase are 0. */
static inline void *createObject(CFAllocatorRef allocator, CFTypeID type, size_t size) {
  char *object = (char *) _CFRuntimeCreateInstance(allocator, type, size - sizeof(CFRuntimeBase), NULL);
  memset(object + sizeof(CFRuntimeBase), 0, size - sizeof(CFRuntimeBase));
  return object;
}
