#import "IOKit.h"
#import <errno.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <pthread.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

// The registry of the device, which the kernel has, is read from two property lists next to this library, one for a plane:
// IOService.plist and IODeviceTree.plist. They are what
//   ioreg -a -l -i -w0 -p IOService
// prints, so those of a device can take their place. Nothing changes in it, and no driver lets anybody open it.
// What the functions answer was sampled with macOS.

const mach_port_t kIOMasterPortDefault = MACH_PORT_NULL;
const mach_port_t kIOMainPortDefault = MACH_PORT_NULL;

#define BSD_NAME "BSD Name"

#pragma mark - The registry

enum { SERVICE_PLANE, DEVICE_TREE_PLANE, PLANES };

static const char *const planeNames[PLANES] = {kIOServicePlane, kIODeviceTreePlane};

typedef struct entry {
  CFMutableDictionaryRef properties;
  CFArrayRef classes; // its class, the class that one comes from, and so on
  int64_t id;
  io_object_t object; // its name while the program has it
  struct {
    CFStringRef name; // NULL when it is not in the plane
    CFStringRef location; // or NULL
    struct entry *parent;
    CFMutableArrayRef children;
  } in[PLANES];
} entry;

static entry *root;

static void __attribute__((noreturn)) die(const char *path, CFTypeRef reason) {
  CFStringRef text = CFCopyDescription(reason);
  char description[1024];
  CFStringGetCString(text, description, sizeof description, kCFStringEncodingUTF8);
  fprintf(stderr, "IOKit cannot use %s: %s\n", path, description);
  abort();
}

static CFTypeRef getRequired(const char *path, CFDictionaryRef node, CFStringRef key) {
  CFTypeRef value = CFDictionaryGetValue(node, key);
  if (!value) {
    CFStringRef reason = CFStringCreateWithFormat(NULL, NULL, CFSTR("no %@, which ioreg -a -l -i prints, in %@"), key, node);
    die(path, reason);
  }
  return value;
}

static CFDictionaryRef copyPlane(const char *path) {
  int fd = open(path, O_RDONLY);
  struct stat st;
  if (fd == -1 || fstat(fd, &st)) {
    die(path, CFStringCreateWithCString(NULL, strerror(errno), kCFStringEncodingUTF8));
  }
  CFMutableDataRef data = CFDataCreateMutable(NULL, 0);
  CFDataSetLength(data, st.st_size);
  for (off_t offset = 0; offset < st.st_size;) {
    ssize_t count = read(fd, CFDataGetMutableBytePtr(data) + offset, st.st_size - offset);
    if (count <= 0) {
      die(path, CFSTR("it cannot be read"));
    }
    offset += count;
  }
  close(fd);
  CFErrorRef error = NULL;
  CFDictionaryRef plane = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, &error);
  if (!plane) {
    die(path, error);
  }
  CFRelease(data);
  return plane;
}

/** Adds what ioreg tells of an entry and of those below it. An entry of both planes is one, which its id tells. */
static entry *addEntry(const char *path, int plane, CFDictionaryRef node, entry *parent, CFMutableDictionaryRef ids) {
  static const CFStringRef told[] = { // by ioreg, and no properties
    CFSTR("IOObjectClass"), CFSTR("IOObjectInheritance"), CFSTR("IOObjectRetainCount"), CFSTR("IORegistryEntryChildren"),
    CFSTR("IORegistryEntryID"), CFSTR("IORegistryEntryLocation"), CFSTR("IORegistryEntryName"), CFSTR("IOServiceBusyState"),
    CFSTR("IOServiceBusyTime"), CFSTR("IOServiceState"),
  };
  CFNumberRef id = getRequired(path, node, CFSTR("IORegistryEntryID"));
  entry *e = (entry *) CFDictionaryGetValue(ids, id);
  if (!e) {
    e = calloc(1, sizeof(entry));
    e->properties = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    e->classes = CFRetain(getRequired(path, node, CFSTR("IOObjectInheritance")));
    CFNumberGetValue(id, kCFNumberSInt64Type, &e->id);
    CFDictionarySetValue(ids, id, e);
  }
  CFIndex count = CFDictionaryGetCount(node);
  const void **keys = malloc(2 * count * sizeof(void *)), **values = keys + count;
  CFDictionaryGetKeysAndValues(node, keys, values);
  for (CFIndex i = 0; i < count; i++) {
    CFDictionarySetValue(e->properties, keys[i], values[i]);
  }
  free(keys);
  for (size_t i = 0; i < sizeof told / sizeof told[0]; i++) {
    CFDictionaryRemoveValue(e->properties, told[i]);
  }
  if (e->in[plane].name) { // it has another parent too
    CFArrayAppendValue(parent->in[plane].children, e);
    return e;
  }
  e->in[plane].name = CFRetain(getRequired(path, node, CFSTR("IORegistryEntryName")));
  CFStringRef location = CFDictionaryGetValue(node, CFSTR("IORegistryEntryLocation"));
  e->in[plane].location = location ? CFRetain(location) : NULL;
  e->in[plane].parent = parent;
  e->in[plane].children = CFArrayCreateMutable(NULL, 0, NULL);
  if (parent) {
    CFArrayAppendValue(parent->in[plane].children, e);
  }
  CFArrayRef children = CFDictionaryGetValue(node, CFSTR("IORegistryEntryChildren"));
  for (CFIndex i = 0; children && i < CFArrayGetCount(children); i++) {
    addEntry(path, plane, CFArrayGetValueAtIndex(children, i), e, ids);
  }
  return e;
}

static void readRegistry(void) {
  static const char *const paths[PLANES] = {
    "/System/Library/Frameworks/IOKit.framework/IOService.plist",
    "/System/Library/Frameworks/IOKit.framework/IODeviceTree.plist",
  };
  CFMutableDictionaryRef ids = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, NULL);
  for (int plane = 0; plane < PLANES; plane++) {
    CFDictionaryRef node = copyPlane(paths[plane]);
    entry *top = addEntry(paths[plane], plane, node, NULL, ids);
    if (root && top != root) {
      die(paths[plane], CFSTR("its Root has another IORegistryEntryID than that of the other plane"));
    }
    root = top;
    CFRelease(node);
  }
  CFRelease(ids);
}

static entry *getRoot(void) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, readRegistry);
  return root;
}

/** @return PLANES when there is no such plane, or none that a property list tells of */
static int getPlane(const char *name) {
  int plane = 0;
  while (plane < PLANES && strcmp(planeNames[plane], name)) {
    plane++;
  }
  return plane;
}

static CFStringRef getName(const entry *e) {
  return e->in[SERVICE_PLANE].name ?: e->in[DEVICE_TREE_PLANE].name;
}

static Boolean conformsTo(const entry *e, CFTypeRef class) {
  return CFArrayContainsValue(e->classes, CFRangeMake(0, CFArrayGetCount(e->classes)), class);
}

static entry *getChild(const entry *e, int plane, CFIndex index) {
  return (entry *) CFArrayGetValueAtIndex(e->in[plane].children, index);
}

static void addBelow(CFMutableArrayRef entries, const entry *e, int plane, Boolean recursively) {
  for (CFIndex i = 0; i < CFArrayGetCount(e->in[plane].children); i++) {
    entry *child = getChild(e, plane, i);
    CFArrayAppendValue(entries, child);
    if (recursively) {
      addBelow(entries, child, plane, TRUE);
    }
  }
}

/** The entries that kIORegistryIterateRecursively and kIORegistryIterateParents ask for, which have to be released. */
static CFMutableArrayRef createEntries(const entry *e, int plane, IOOptionBits options) {
  CFMutableArrayRef entries = CFArrayCreateMutable(NULL, 0, NULL);
  if (e->in[plane].name) {
    Boolean recursively = (options & kIORegistryIterateRecursively) != 0;
    if (options & kIORegistryIterateParents) {
      for (entry *parent = e->in[plane].parent; parent; parent = recursively ? parent->in[plane].parent : NULL) {
        CFArrayAppendValue(entries, parent);
      }
    } else {
      addBelow(entries, e, plane, recursively);
    }
  }
  return entries;
}

/** Whether the first bytes are the name of the entry in a path: "arm-io" or "arm-io@2240000". */
static Boolean isCalled(const entry *e, int plane, const char *text, size_t length) {
  CFStringRef name = e->in[plane].name, location = e->in[plane].location;
  CFStringRef full = location ? CFStringCreateWithFormat(NULL, NULL, CFSTR("%@@%@"), name, location) : CFRetain(name);
  CFStringRef wanted = CFStringCreateWithBytes(NULL, (const UInt8 *) text, length, kCFStringEncodingUTF8, FALSE);
  Boolean called = wanted && (CFEqual(wanted, name) || CFEqual(wanted, full));
  if (wanted) {
    CFRelease(wanted);
  }
  CFRelease(full);
  return called;
}

/** @param path "IODeviceTree:/product/camera", where / is what is below the root */
static entry *findPath(const char *path) {
  int plane = 0;
  while (plane < PLANES && (strncmp(path, planeNames[plane], strlen(planeNames[plane])) || path[strlen(planeNames[plane])] != ':')) {
    plane++;
  }
  if (plane == PLANES) {
    return NULL;
  }
  const char *rest = path + strlen(planeNames[plane]) + 1;
  if (*rest != '/') {
    return NULL;
  }
  entry *e = getChild(getRoot(), plane, 0);
  if (!rest[1]) {
    return e;
  }
  while (e && *rest == '/') {
    size_t length = strcspn(++rest, "/");
    entry *found = NULL;
    for (CFIndex i = 0; !found && i < CFArrayGetCount(e->in[plane].children); i++) {
      entry *child = getChild(e, plane, i);
      found = isCalled(child, plane, rest, length) ? child : NULL;
    }
    e = found;
    rest += length;
  }
  return e;
}

/** @return NULL for the root, and for an entry that is not in the plane */
static CFStringRef copyPath(const entry *e, int plane) {
  if (plane == PLANES || !e->in[plane].parent) {
    return NULL;
  }
  CFMutableStringRef path = CFStringCreateMutable(NULL, 0);
  for (; e->in[plane].parent->in[plane].parent; e = e->in[plane].parent) {
    if (e->in[plane].location) {
      CFStringInsert(path, 0, e->in[plane].location);
      CFStringInsert(path, 0, CFSTR("@"));
    }
    CFStringInsert(path, 0, e->in[plane].name);
    CFStringInsert(path, 0, CFSTR("/"));
  }
  if (!CFStringGetLength(path)) {
    CFStringAppend(path, CFSTR("/"));
  }
  CFStringRef full = CFStringCreateWithFormat(NULL, NULL, CFSTR("%s:%@"), planeNames[plane], path);
  CFRelease(path);
  return full;
}

#pragma mark - Objects

/** What an io_object_t names: an entry of the registry, or else one that the caller has made. */
typedef struct {
  entry *entry;
  const char *class; // of one without an entry
  uint32_t references;
  CFArrayRef entries; // of an iterator
  CFIndex next;
} object;

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER; // for the objects
static object **objects;
static uint32_t objectCount;

#define FIRST_OBJECT 0x200 // above the names of the ports that the program has

static object *getObject(io_object_t name) {
  uint32_t index = (name >> 8) - FIRST_OBJECT;
  return (name & 0xff) == 3 && index < objectCount ? objects[index] : NULL;
}

static io_object_t addObject(object value) {
  uint32_t index = 0;
  while (index < objectCount && objects[index]) {
    index++;
  }
  if (index == objectCount) {
    objects = realloc(objects, ++objectCount * sizeof(object *));
  }
  objects[index] = malloc(sizeof(object));
  *objects[index] = value;
  objects[index]->references = 1;
  return (index + FIRST_OBJECT) << 8 | 3;
}

/** An entry has the same name as long as the caller has it. */
static io_object_t nameEntry(entry *e) {
  if (!e) {
    return IO_OBJECT_NULL;
  }
  if (e->object) {
    getObject(e->object)->references++;
  } else {
    e->object = addObject((object) {.entry = e});
  }
  return e->object;
}

static io_object_t giveEntry(entry *e) {
  pthread_mutex_lock(&mutex);
  io_object_t name = nameEntry(e);
  pthread_mutex_unlock(&mutex);
  return name;
}

static io_object_t giveObject(object value) {
  pthread_mutex_lock(&mutex);
  io_object_t name = addObject(value);
  pthread_mutex_unlock(&mutex);
  return name;
}

/** @param entries is released with the iterator */
static io_iterator_t giveIterator(CFArrayRef entries) {
  return giveObject((object) {.class = "IOUserIterator", .entries = entries});
}

/** @return KERN_SUCCESS with the entry, or the error for something else */
static kern_return_t getEntry(io_object_t name, entry **e) {
  pthread_mutex_lock(&mutex);
  object *o = getObject(name);
  *e = o ? o->entry : NULL;
  pthread_mutex_unlock(&mutex);
  return !o ? MACH_SEND_INVALID_DEST : *e ? KERN_SUCCESS : kIOReturnBadArgument;
}

kern_return_t IOObjectRetain(io_object_t name) {
  if (!name) {
    return KERN_SUCCESS;
  }
  pthread_mutex_lock(&mutex);
  object *o = getObject(name);
  if (o) {
    o->references++;
  }
  pthread_mutex_unlock(&mutex);
  return o ? KERN_SUCCESS : KERN_INVALID_NAME;
}

kern_return_t IOObjectRelease(io_object_t name) {
  if (!name) {
    return KERN_SUCCESS;
  }
  pthread_mutex_lock(&mutex);
  object *o = getObject(name);
  if (o && !--o->references) {
    if (o->entry) {
      o->entry->object = IO_OBJECT_NULL;
    }
    if (o->entries) {
      CFRelease(o->entries);
    }
    objects[(name >> 8) - FIRST_OBJECT] = NULL;
    free(o);
  }
  pthread_mutex_unlock(&mutex);
  return o ? KERN_SUCCESS : KERN_INVALID_NAME;
}

uint32_t IOObjectGetUserRetainCount(io_object_t name) {
  pthread_mutex_lock(&mutex);
  object *o = getObject(name);
  uint32_t references = o ? o->references : 0;
  pthread_mutex_unlock(&mutex);
  return references;
}

CFStringRef IOObjectCopyClass(io_object_t name) {
  pthread_mutex_lock(&mutex);
  object *o = getObject(name);
  CFStringRef class = !o ? NULL : o->entry ? CFRetain(CFArrayGetValueAtIndex(o->entry->classes, 0)) : CFStringCreateWithCString(NULL, o->class, kCFStringEncodingUTF8);
  pthread_mutex_unlock(&mutex);
  return class;
}

static kern_return_t putString(CFStringRef text, char *buffer, CFIndex size) {
  return CFStringGetCString(text, buffer, size, kCFStringEncodingUTF8) ? KERN_SUCCESS : kIOReturnBadArgument;
}

kern_return_t IOObjectGetClass(io_object_t name, io_name_t className) {
  CFStringRef class = IOObjectCopyClass(name);
  if (!class) {
    return MACH_SEND_INVALID_DEST;
  }
  kern_return_t ret = putString(class, className, sizeof(io_name_t));
  CFRelease(class);
  return ret;
}

boolean_t IOObjectConformsTo(io_object_t name, const io_name_t className) {
  CFStringRef wanted = CFStringCreateWithCString(NULL, className, kCFStringEncodingUTF8), class = IOObjectCopyClass(name);
  entry *e;
  boolean_t conforms = wanted && class && (getEntry(name, &e) ? CFEqual(class, wanted) || CFEqual(wanted, CFSTR("OSObject")) : conformsTo(e, wanted));
  if (class) {
    CFRelease(class);
  }
  if (wanted) {
    CFRelease(wanted);
  }
  return conforms;
}

boolean_t IOObjectIsEqualTo(io_object_t object, io_object_t other) {
  return object == other;
}

static CFStringRef findSuperclass(const entry *e, CFStringRef class) {
  CFIndex count = CFArrayGetCount(e->classes), index = CFArrayGetFirstIndexOfValue(e->classes, CFRangeMake(0, count), class);
  if (index != kCFNotFound) {
    return index + 1 < count ? CFArrayGetValueAtIndex(e->classes, index + 1) : NULL;
  }
  for (int plane = 0; plane < PLANES; plane++) {
    for (CFIndex i = 0; e->in[plane].name && i < CFArrayGetCount(e->in[plane].children); i++) {
      CFStringRef found = findSuperclass(getChild(e, plane, i), class);
      if (found) {
        return found;
      }
    }
  }
  return NULL;
}

/** Knows the classes of what is in the registry. */
CFStringRef IOObjectCopySuperclassForClass(CFStringRef class) {
  CFStringRef super = findSuperclass(getRoot(), class);
  return super ? CFRetain(super) : NULL;
}

#pragma mark - Iterators

io_object_t IOIteratorNext(io_iterator_t iterator) {
  pthread_mutex_lock(&mutex);
  object *o = getObject(iterator);
  io_object_t next = o && o->entries && o->next < CFArrayGetCount(o->entries) ? nameEntry((entry *) CFArrayGetValueAtIndex(o->entries, o->next++)) : IO_OBJECT_NULL;
  pthread_mutex_unlock(&mutex);
  return next;
}

void IOIteratorReset(io_iterator_t iterator) {
  pthread_mutex_lock(&mutex);
  object *o = getObject(iterator);
  if (o) {
    o->next = 0;
  }
  pthread_mutex_unlock(&mutex);
}

boolean_t IOIteratorIsValid(io_iterator_t iterator) {
  pthread_mutex_lock(&mutex);
  object *o = getObject(iterator);
  boolean_t valid = o && o->entries;
  pthread_mutex_unlock(&mutex);
  return valid;
}

#pragma mark - Entries

kern_return_t IOMainPort(mach_port_t bootstrapPort, mach_port_t *mainPort) {
  *mainPort = mach_host_self();
  return KERN_SUCCESS;
}

kern_return_t IOMasterPort(mach_port_t bootstrapPort, mach_port_t *masterPort) {
  return IOMainPort(bootstrapPort, masterPort);
}

io_registry_entry_t IORegistryGetRootEntry(mach_port_t mainPort) {
  return giveEntry(getRoot());
}

io_registry_entry_t IORegistryEntryFromPath(mach_port_t mainPort, const io_string_t path) {
  return giveEntry(findPath(path));
}

io_registry_entry_t IORegistryEntryCopyFromPath(mach_port_t mainPort, CFStringRef path) {
  io_string_t text;
  return CFStringGetCString(path, text, sizeof text, kCFStringEncodingUTF8) ? giveEntry(findPath(text)) : IO_OBJECT_NULL;
}

kern_return_t IORegistryEntryGetName(io_registry_entry_t name, io_name_t result) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  return ret ?: putString(getName(e), result, sizeof(io_name_t));
}

kern_return_t IORegistryEntryGetNameInPlane(io_registry_entry_t name, const io_name_t planeName, io_name_t result) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  if (ret) {
    return ret;
  }
  int plane = getPlane(planeName);
  return putString(plane != PLANES && e->in[plane].name ? e->in[plane].name : getName(e), result, sizeof(io_name_t));
}

kern_return_t IORegistryEntryGetLocationInPlane(io_registry_entry_t name, const io_name_t planeName, io_name_t result) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  if (ret) {
    return ret;
  }
  int plane = getPlane(planeName);
  CFStringRef location = plane == PLANES ? NULL : e->in[plane].location;
  return location ? putString(location, result, sizeof(io_name_t)) : kIOReturnNotFound;
}

CFStringRef IORegistryEntryCopyPath(io_registry_entry_t name, const io_name_t planeName) {
  entry *e;
  return getEntry(name, &e) ? NULL : copyPath(e, getPlane(planeName));
}

kern_return_t IORegistryEntryGetPath(io_registry_entry_t name, const io_name_t planeName, io_string_t result) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  if (ret) {
    return ret;
  }
  CFStringRef path = copyPath(e, getPlane(planeName));
  if (!path) {
    return kIOReturnBadArgument;
  }
  ret = putString(path, result, sizeof(io_string_t));
  CFRelease(path);
  return ret;
}

kern_return_t IORegistryEntryGetRegistryEntryID(io_registry_entry_t name, uint64_t *id) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  if (!ret) {
    *id = e->id;
  }
  return ret;
}

boolean_t IORegistryEntryInPlane(io_registry_entry_t name, const io_name_t planeName) {
  entry *e;
  int plane = getPlane(planeName);
  return !getEntry(name, &e) && plane != PLANES && e->in[plane].parent;
}

static kern_return_t giveEntries(io_registry_entry_t name, const char *planeName, IOOptionBits options, kern_return_t noPlane, io_iterator_t *iterator) {
  entry *e;
  *iterator = IO_OBJECT_NULL;
  kern_return_t ret = getEntry(name, &e);
  if (ret) {
    return ret;
  }
  int plane = getPlane(planeName);
  if (plane == PLANES) {
    return noPlane;
  }
  *iterator = giveIterator(createEntries(e, plane, options));
  return KERN_SUCCESS;
}

kern_return_t IORegistryEntryGetChildIterator(io_registry_entry_t name, const io_name_t plane, io_iterator_t *iterator) {
  return giveEntries(name, plane, 0, KERN_SUCCESS, iterator);
}

kern_return_t IORegistryEntryGetParentIterator(io_registry_entry_t name, const io_name_t plane, io_iterator_t *iterator) {
  return giveEntries(name, plane, kIORegistryIterateParents, KERN_SUCCESS, iterator);
}

kern_return_t IORegistryEntryCreateIterator(io_registry_entry_t name, const io_name_t plane, IOOptionBits options, io_iterator_t *iterator) {
  return giveEntries(name, plane, options, kIOReturnBadArgument, iterator);
}

kern_return_t IORegistryCreateIterator(mach_port_t mainPort, const io_name_t plane, IOOptionBits options, io_iterator_t *iterator) {
  io_registry_entry_t top = IORegistryGetRootEntry(mainPort);
  kern_return_t ret = giveEntries(top, plane, options, kIOReturnBadArgument, iterator);
  IOObjectRelease(top);
  return ret;
}

static kern_return_t giveFirst(io_registry_entry_t name, const char *plane, IOOptionBits options, io_registry_entry_t *first) {
  io_iterator_t iterator;
  *first = IO_OBJECT_NULL;
  kern_return_t ret = giveEntries(name, plane, options, KERN_SUCCESS, &iterator);
  if (ret) {
    return ret;
  }
  *first = IOIteratorNext(iterator);
  IOObjectRelease(iterator);
  return *first ? KERN_SUCCESS : kIOReturnNoDevice;
}

kern_return_t IORegistryEntryGetChildEntry(io_registry_entry_t name, const io_name_t plane, io_registry_entry_t *child) {
  return giveFirst(name, plane, 0, child);
}

kern_return_t IORegistryEntryGetParentEntry(io_registry_entry_t name, const io_name_t plane, io_registry_entry_t *parent) {
  return giveFirst(name, plane, kIORegistryIterateParents, parent);
}

#pragma mark - Properties

kern_return_t IORegistryEntryCreateCFProperties(io_registry_entry_t name, CFMutableDictionaryRef *properties, CFAllocatorRef allocator, IOOptionBits options) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  if (!ret) {
    *properties = (CFMutableDictionaryRef) CFPropertyListCreateDeepCopy(allocator, e->properties, kCFPropertyListMutableContainers);
  }
  return ret;
}

CFTypeRef IORegistryEntrySearchCFProperty(io_registry_entry_t name, const io_name_t planeName, CFStringRef key, CFAllocatorRef allocator, IOOptionBits options) {
  entry *e;
  if (getEntry(name, &e)) {
    return NULL;
  }
  CFTypeRef value = CFDictionaryGetValue(e->properties, key);
  int plane = options & kIORegistryIterateRecursively ? getPlane(planeName) : PLANES;
  if (!value && plane != PLANES) {
    CFArrayRef entries = createEntries(e, plane, options);
    for (CFIndex i = 0; !value && i < CFArrayGetCount(entries); i++) {
      value = CFDictionaryGetValue(((const entry *) CFArrayGetValueAtIndex(entries, i))->properties, key);
    }
    CFRelease(entries);
  }
  return value ? CFPropertyListCreateDeepCopy(allocator, value, kCFPropertyListMutableContainers) : NULL;
}

CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t name, CFStringRef key, CFAllocatorRef allocator, IOOptionBits options) {
  return IORegistryEntrySearchCFProperty(name, kIOServicePlane, key, allocator, 0);
}

kern_return_t IORegistryEntryGetProperty(io_registry_entry_t name, const io_name_t propertyName, io_struct_inband_t buffer, uint32_t *size) {
  entry *e;
  kern_return_t ret = getEntry(name, &e);
  if (ret) {
    return ret;
  }
  CFStringRef key = CFStringCreateWithCString(NULL, propertyName, kCFStringEncodingUTF8);
  CFTypeRef value = CFDictionaryGetValue(e->properties, key);
  CFRelease(key);
  if (!value) {
    return kIOReturnNoResources;
  }
  CFTypeID type = CFGetTypeID(value);
  char text[sizeof(io_struct_inband_t)];
  const void *bytes = text;
  CFIndex length;
  if (type == CFDataGetTypeID()) {
    bytes = CFDataGetBytePtr(value);
    length = CFDataGetLength(value);
  } else if (type == CFStringGetTypeID()) {
    ret = putString(value, text, sizeof text);
    length = ret ? 0 : strlen(text) + 1;
  } else if (type == CFNumberGetTypeID()) {
    CFNumberGetValue(value, kCFNumberSInt64Type, text);
    length = CFNumberGetByteSize(value);
  } else if (type == CFBooleanGetTypeID()) {
    strcpy(text, CFBooleanGetValue(value) ? "Yes" : "No");
    length = strlen(text) + 1;
  } else {
    return kIOReturnBadArgument;
  }
  if (length > *size) {
    return kIOReturnIPCError;
  }
  memcpy(buffer, bytes, length);
  *size = (uint32_t) length;
  return ret;
}

kern_return_t IORegistryEntrySetCFProperties(io_registry_entry_t name, CFTypeRef properties) {
  entry *e;
  return getEntry(name, &e) ?: kIOReturnUnsupported;
}

kern_return_t IORegistryEntrySetCFProperty(io_registry_entry_t name, CFStringRef key, CFTypeRef property) {
  return IORegistryEntrySetCFProperties(name, property);
}

#pragma mark - Matching

static CFMutableDictionaryRef createMatching(const char *key, CFTypeRef value) {
  CFMutableDictionaryRef matching = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
  CFDictionarySetValue(matching, name, value);
  CFRelease(name);
  CFRelease(value);
  return matching;
}

CFMutableDictionaryRef IOServiceMatching(const char *name) {
  return createMatching(kIOProviderClassKey, CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8));
}

CFMutableDictionaryRef IOServiceNameMatching(const char *name) {
  return createMatching(kIONameMatchKey, CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8));
}

CFMutableDictionaryRef IOBSDNameMatching(mach_port_t mainPort, uint32_t options, const char *bsdName) {
  return createMatching(BSD_NAME, CFStringCreateWithCString(NULL, bsdName, kCFStringEncodingUTF8));
}

CFMutableDictionaryRef IOOpenFirmwarePathMatching(mach_port_t mainPort, uint32_t options, const char *path) {
  return createMatching(kIOPathMatchKey, CFStringCreateWithFormat(NULL, NULL, CFSTR(kIODeviceTreePlane ":%s"), path));
}

CFMutableDictionaryRef IORegistryEntryIDMatching(uint64_t id) {
  return createMatching(kIORegistryEntryIDKey, CFNumberCreate(NULL, kCFNumberSInt64Type, &id));
}

/** Whether one of the strings in the property, each of which ends with a 0, is the name. */
static Boolean holdsName(const entry *e, CFStringRef key, const char *name) {
  CFDataRef value = CFDictionaryGetValue(e->properties, key);
  if (!value || CFGetTypeID(value) != CFDataGetTypeID()) {
    return FALSE;
  }
  const char *text = (const char *) CFDataGetBytePtr(value), *end = text + CFDataGetLength(value);
  while (text < end) {
    size_t length = strnlen(text, end - text);
    if (length == strlen(name) && !memcmp(text, name, length)) {
      return TRUE;
    }
    text += length + 1;
  }
  return FALSE;
}

/** By its name, or by what the device tree says that it is. */
static Boolean matchesName(const entry *e, CFTypeRef wanted) {
  io_name_t name;
  return CFEqual(getName(e), wanted) || (!putString(wanted, name, sizeof name) && (holdsName(e, CFSTR("name"), name) ||
      holdsName(e, CFSTR("compatible"), name) || holdsName(e, CFSTR("device_type"), name) || holdsName(e, CFSTR("model"), name)));
}

static Boolean hasProperty(const entry *e, CFTypeRef key) {
  return CFDictionaryContainsKey(e->properties, key);
}

static Boolean hasProperties(const entry *e, CFTypeRef wanted) {
  CFIndex count = CFDictionaryGetCount(wanted);
  const void **keys = malloc(2 * count * sizeof(void *)), **values = keys + count;
  CFDictionaryGetKeysAndValues(wanted, keys, values);
  Boolean has = TRUE;
  for (CFIndex i = 0; has && i < count; i++) {
    CFTypeRef value = CFDictionaryGetValue(e->properties, keys[i]);
    has = value && CFEqual(value, values[i]);
  }
  free(keys);
  return has;
}

/** Whether what the key asks for, or one of it when that is an array, is true of the entry. */
static Boolean matchesOne(const entry *e, CFDictionaryRef matching, CFStringRef key, Boolean (*test)(const entry *e, CFTypeRef wanted)) {
  CFTypeRef wanted = CFDictionaryGetValue(matching, key);
  if (!wanted || CFGetTypeID(wanted) != CFArrayGetTypeID()) {
    return !wanted || test(e, wanted);
  }
  Boolean matches = FALSE;
  for (CFIndex i = 0; !matches && i < CFArrayGetCount(wanted); i++) {
    matches = test(e, CFArrayGetValueAtIndex(wanted, i));
  }
  return matches;
}

static Boolean isAtPath(const entry *e, CFTypeRef wanted) {
  io_string_t path;
  return !putString(wanted, path, sizeof path) && findPath(path) == e;
}

static Boolean isAtLocation(const entry *e, CFTypeRef wanted) {
  CFStringRef location = e->in[SERVICE_PLANE].location;
  return location && CFEqual(location, wanted);
}

static Boolean hasID(const entry *e, CFTypeRef wanted) {
  int64_t id;
  return CFNumberGetValue(wanted, kCFNumberSInt64Type, &id) && id == e->id;
}

static Boolean hasBSDName(const entry *e, CFTypeRef wanted) {
  CFTypeRef name = CFDictionaryGetValue(e->properties, CFSTR(BSD_NAME));
  return name && CFEqual(name, wanted);
}

static Boolean matches(const entry *e, CFTypeRef matching);

static Boolean hasParent(const entry *e, CFTypeRef matching) {
  const entry *parent = e->in[SERVICE_PLANE].parent;
  while (parent && !matches(parent, matching)) {
    parent = parent->in[SERVICE_PLANE].parent;
  }
  return parent != NULL;
}

/** Keys that are not known to the kernel do not matter. */
static Boolean matches(const entry *e, CFTypeRef matching) {
  return matchesOne(e, matching, CFSTR(kIOProviderClassKey), conformsTo) &&
      matchesOne(e, matching, CFSTR(kIONameMatchKey), matchesName) &&
      matchesOne(e, matching, CFSTR(kIOPropertyMatchKey), hasProperties) &&
      matchesOne(e, matching, CFSTR(kIOPropertyExistsMatchKey), hasProperty) &&
      matchesOne(e, matching, CFSTR(BSD_NAME), hasBSDName) &&
      matchesOne(e, matching, CFSTR(kIORegistryEntryIDKey), hasID) &&
      matchesOne(e, matching, CFSTR(kIOPathMatchKey), isAtPath) &&
      matchesOne(e, matching, CFSTR(kIOLocationMatchKey), isAtLocation) &&
      matchesOne(e, matching, CFSTR(kIOParentMatchKey), hasParent);
}

/** The services that match, which are in the service plane. */
static CFMutableArrayRef createMatches(CFDictionaryRef matching) {
  CFMutableArrayRef entries = createEntries(getRoot(), SERVICE_PLANE, kIORegistryIterateRecursively);
  for (CFIndex i = CFArrayGetCount(entries) - 1; i >= 0; i--) {
    if (!matches(CFArrayGetValueAtIndex(entries, i), matching)) {
      CFArrayRemoveValueAtIndex(entries, i);
    }
  }
  return entries;
}

io_service_t IOServiceGetMatchingService(mach_port_t mainPort, CFDictionaryRef matching) {
  if (!matching) {
    return IO_OBJECT_NULL;
  }
  CFArrayRef entries = createMatches(matching);
  io_service_t service = CFArrayGetCount(entries) ? giveEntry((entry *) CFArrayGetValueAtIndex(entries, 0)) : IO_OBJECT_NULL;
  CFRelease(entries);
  CFRelease(matching);
  return service;
}

kern_return_t IOServiceGetMatchingServices(mach_port_t mainPort, CFDictionaryRef matching, io_iterator_t *existing) {
  if (!matching) {
    return kIOReturnBadArgument;
  }
  CFArrayRef entries = createMatches(matching);
  CFRelease(matching);
  if (CFArrayGetCount(entries)) {
    *existing = giveIterator(entries);
  } else {
    *existing = IO_OBJECT_NULL;
    CFRelease(entries);
  }
  return KERN_SUCCESS;
}

kern_return_t IOServiceMatchPropertyTable(io_service_t service, CFDictionaryRef matching, boolean_t *result) {
  entry *e;
  kern_return_t ret = getEntry(service, &e);
  if (!ret) {
    *result = matches(e, matching);
  }
  return ret;
}

#pragma mark - Services

kern_return_t IOServiceGetBusyState(io_service_t service, uint32_t *busyState) {
  entry *e;
  kern_return_t ret = getEntry(service, &e);
  if (!ret) {
    *busyState = 0;
  }
  return ret;
}

kern_return_t IOServiceWaitQuiet(io_service_t service, mach_timespec_t *waitTime) {
  entry *e;
  return getEntry(service, &e);
}

kern_return_t IOKitWaitQuiet(mach_port_t mainPort, mach_timespec_t *waitTime) {
  return KERN_SUCCESS;
}

kern_return_t IOServiceOpen(io_service_t service, task_port_t task, uint32_t type, io_connect_t *connect) {
  entry *e;
  *connect = IO_OBJECT_NULL;
  return getEntry(service, &e) ?: kIOReturnUnsupported;
}

// As no service can be opened there is nothing that these could be called with

#define NO_CONNECTION(function, ...) \
  kern_return_t function(io_connect_t connect, ##__VA_ARGS__) { \
    return MACH_SEND_INVALID_DEST; \
  }

NO_CONNECTION(IOServiceClose)
NO_CONNECTION(IOConnectAddRef)
NO_CONNECTION(IOConnectRelease)
NO_CONNECTION(IOConnectGetService, io_service_t *service)
NO_CONNECTION(IOConnectAddClient, io_connect_t client)
NO_CONNECTION(IOConnectSetNotificationPort, uint32_t type, mach_port_t port, uintptr_t reference)
NO_CONNECTION(IOConnectSetCFProperties, CFTypeRef properties)
NO_CONNECTION(IOConnectSetCFProperty, CFStringRef key, CFTypeRef property)
NO_CONNECTION(IOConnectMapMemory, uint32_t memoryType, task_port_t intoTask, mach_vm_address_t *atAddress, mach_vm_size_t *ofSize, IOOptionBits options)
NO_CONNECTION(IOConnectMapMemory64, uint32_t memoryType, task_port_t intoTask, mach_vm_address_t *atAddress, mach_vm_size_t *ofSize, IOOptionBits options)
NO_CONNECTION(IOConnectUnmapMemory, uint32_t memoryType, task_port_t fromTask, mach_vm_address_t atAddress)
NO_CONNECTION(IOConnectUnmapMemory64, uint32_t memoryType, task_port_t fromTask, mach_vm_address_t atAddress)
NO_CONNECTION(IOConnectCallMethod, uint32_t selector, const uint64_t *input, uint32_t inputCnt, const void *inputStruct, size_t inputStructCnt,
    uint64_t *output, uint32_t *outputCnt, void *outputStruct, size_t *outputStructCnt)
NO_CONNECTION(IOConnectCallAsyncMethod, uint32_t selector, mach_port_t wakePort, uint64_t *reference, uint32_t referenceCnt, const uint64_t *input,
    uint32_t inputCnt, const void *inputStruct, size_t inputStructCnt, uint64_t *output, uint32_t *outputCnt, void *outputStruct, size_t *outputStructCnt)
NO_CONNECTION(IOConnectCallStructMethod, uint32_t selector, const void *inputStruct, size_t inputStructCnt, void *outputStruct, size_t *outputStructCnt)
NO_CONNECTION(IOConnectCallAsyncStructMethod, uint32_t selector, mach_port_t wakePort, uint64_t *reference, uint32_t referenceCnt,
    const void *inputStruct, size_t inputStructCnt, void *outputStruct, size_t *outputStructCnt)
NO_CONNECTION(IOConnectCallScalarMethod, uint32_t selector, const uint64_t *input, uint32_t inputCnt, uint64_t *output, uint32_t *outputCnt)
NO_CONNECTION(IOConnectCallAsyncScalarMethod, uint32_t selector, mach_port_t wakePort, uint64_t *reference, uint32_t referenceCnt,
    const uint64_t *input, uint32_t inputCnt, uint64_t *output, uint32_t *outputCnt)

#pragma mark - Notifications, of which none ever comes

struct IONotificationPort {
  mach_port_t port;
  CFRunLoopSourceRef source;
};

IONotificationPortRef IONotificationPortCreate(mach_port_t mainPort) {
  IONotificationPortRef notify = calloc(1, sizeof(struct IONotificationPort));
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &notify->port);
  return notify;
}

void IONotificationPortDestroy(IONotificationPortRef notify) {
  if (notify->source) {
    CFRunLoopSourceInvalidate(notify->source);
    CFRelease(notify->source);
  }
  mach_port_mod_refs(mach_task_self(), notify->port, MACH_PORT_RIGHT_RECEIVE, -1);
  free(notify);
}

CFRunLoopSourceRef IONotificationPortGetRunLoopSource(IONotificationPortRef notify) {
  if (!notify->source) {
    CFMachPortRef port = CFMachPortCreateWithPort(NULL, notify->port, NULL, NULL, NULL);
    notify->source = CFMachPortCreateRunLoopSource(NULL, port, 0);
    CFRelease(port);
  }
  return notify->source;
}

mach_port_t IONotificationPortGetMachPort(IONotificationPortRef notify) {
  return notify->port;
}

void IONotificationPortSetDispatchQueue(IONotificationPortRef notify, dispatch_queue_t queue) {
}

kern_return_t IOServiceAddMatchingNotification(IONotificationPortRef notify, const io_name_t type, CFDictionaryRef matching, IOServiceMatchingCallback callback, void *context, io_iterator_t *notification) {
  if (!matching) {
    return kIOReturnBadArgument;
  }
  Boolean leaves = !strcmp(type, kIOTerminatedNotification);
  *notification = giveIterator(leaves ? CFArrayCreate(NULL, NULL, 0, NULL) : createMatches(matching));
  CFRelease(matching);
  return KERN_SUCCESS;
}

kern_return_t IOServiceAddInterestNotification(IONotificationPortRef notify, io_service_t service, const io_name_t type, IOServiceInterestCallback callback, void *context, io_object_t *notification) {
  entry *e;
  kern_return_t ret = getEntry(service, &e);
  if (!ret) {
    *notification = giveObject((object) {.class = "IOServiceMessageUserNotification"});
  }
  return ret;
}

#pragma mark - Power sources

static entry *findBattery(void) {
  CFMutableDictionaryRef matching = IOServiceMatching("IOPMPowerSource");
  CFArrayRef entries = createMatches(matching);
  entry *battery = CFArrayGetCount(entries) ? (entry *) CFArrayGetValueAtIndex(entries, 0) : NULL;
  CFRelease(entries);
  CFRelease(matching);
  return battery;
}

static Boolean isTrue(const entry *e, CFStringRef key) {
  CFTypeRef value = CFDictionaryGetValue(e->properties, key);
  return value && CFBooleanGetValue(value);
}

static int getInt(const entry *e, CFStringRef key) {
  int value = 0;
  CFTypeRef number = CFDictionaryGetValue(e->properties, key);
  if (number) {
    CFNumberGetValue(number, kCFNumberIntType, &value);
  }
  return value;
}

static void setInt(CFMutableDictionaryRef dictionary, CFStringRef key, int value) {
  CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &value);
  CFDictionarySetValue(dictionary, key, number);
  CFRelease(number);
}

/** One for the battery that the registry has. */
CFTypeRef IOPSCopyPowerSourcesInfo(void) {
  CFMutableArrayRef info = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
  const entry *battery = findBattery();
  if (battery) {
    Boolean external = isTrue(battery, CFSTR("ExternalConnected")), charging = isTrue(battery, CFSTR("IsCharging"));
    int capacity = getInt(battery, CFSTR("MaxCapacity"));
    CFMutableDictionaryRef source = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(source, CFSTR("Name"), CFSTR("InternalBattery-0"));
    CFDictionarySetValue(source, CFSTR("Type"), CFSTR("InternalBattery"));
    CFDictionarySetValue(source, CFSTR("Transport Type"), CFSTR("Internal"));
    CFDictionarySetValue(source, CFSTR("Power Source State"), external ? CFSTR("AC Power") : CFSTR("Battery Power"));
    CFDictionarySetValue(source, CFSTR("Is Present"), kCFBooleanTrue);
    CFDictionarySetValue(source, CFSTR("Is Charging"), charging ? kCFBooleanTrue : kCFBooleanFalse);
    if (isTrue(battery, CFSTR("FullyCharged"))) {
      CFDictionarySetValue(source, CFSTR("Is Charged"), kCFBooleanTrue);
    }
    setInt(source, CFSTR("Current Capacity"), capacity ? getInt(battery, CFSTR("CurrentCapacity")) * 100 / capacity : 0);
    setInt(source, CFSTR("Max Capacity"), 100);
    setInt(source, CFSTR("Current"), getInt(battery, CFSTR("Amperage")));
    setInt(source, CFSTR("Time to Empty"), charging ? 0 : getInt(battery, CFSTR("TimeRemaining")));
    setInt(source, CFSTR("Time to Full Charge"), charging ? getInt(battery, CFSTR("TimeRemaining")) : 0);
    CFArrayAppendValue(info, source);
    CFRelease(source);
  }
  return info;
}

CFArrayRef IOPSCopyPowerSourcesList(CFTypeRef info) {
  return CFArrayCreateCopy(NULL, info);
}

CFDictionaryRef IOPSGetPowerSourceDescription(CFTypeRef info, CFTypeRef source) {
  return source;
}

CFStringRef IOPSGetProvidingPowerSourceType(CFTypeRef info) {
  return !CFArrayGetCount(info) ? CFSTR("AC Power") : CFDictionaryGetValue(CFArrayGetValueAtIndex(info, 0), CFSTR("Power Source State"));
}

CFTimeInterval IOPSGetTimeRemainingEstimate(void) {
  const entry *battery = findBattery();
  if (!battery || isTrue(battery, CFSTR("ExternalConnected"))) {
    return -2; // kIOPSTimeRemainingUnlimited
  }
  int minutes = getInt(battery, CFSTR("TimeRemaining"));
  return minutes ? minutes * 60 : -1; // kIOPSTimeRemainingUnknown
}

#pragma mark - Events of the buttons and sensors, of which there are none

IOHIDEventSystemClientRef IOHIDEventSystemClientCreate(CFAllocatorRef allocator) {
  return NULL;
}

void IOHIDEventSystemClientSetMatching(IOHIDEventSystemClientRef client, CFDictionaryRef matching) {
}

CFArrayRef IOHIDEventSystemClientCopyServices(IOHIDEventSystemClientRef client) {
  return NULL;
}

IOHIDEventRef IOHIDServiceClientCopyEvent(IOHIDServiceClientRef service, int64_t type, int32_t options, int64_t timestamp) {
  return NULL;
}

IOHIDEventRef IOHIDEventCreateKeyboardEvent(CFAllocatorRef allocator, uint64_t time, uint32_t usagePage, uint32_t usage, Boolean down, IOOptionBits options) {
  return NULL;
}
