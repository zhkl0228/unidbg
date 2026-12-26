#include <CoreFoundation/CoreFoundation.h>
#undef __API_UNAVAILABLE
#define __API_UNAVAILABLE(...) // the SDK of iOS hides some functions, which are there
#include <IOKit/IOKitLib.h>
#include <TargetConditionals.h>
#include <mach/mach.h>
#include <pthread.h>
#include <string.h>
#include "io_test.h"

// The registry of IOKit. The functions run the same on a Mac with Apple silicon, whose device tree has the same nodes.

extern CFTypeRef IOPSCopyPowerSourcesInfo(void);
extern CFArrayRef IOPSCopyPowerSourcesList(CFTypeRef info);
extern CFDictionaryRef IOPSGetPowerSourceDescription(CFTypeRef info, CFTypeRef source);
extern CFStringRef IOPSGetProvidingPowerSourceType(CFTypeRef info);

#define DEVICE_TREE kIODeviceTreePlane
#define SERVICE kIOServicePlane
#define PORT MACH_PORT_NULL

static io_registry_entry_t at(const char *path) {
  return IORegistryEntryFromPath(PORT, path);
}

static int is_named(io_registry_entry_t entry, const char *name) {
  io_name_t text;
  return IORegistryEntryGetName(entry, text) == KERN_SUCCESS && !strcmp(text, name);
}

static int is_at(io_registry_entry_t entry, const char *plane, const char *path) {
  io_string_t text;
  return IORegistryEntryGetPath(entry, plane, text) == KERN_SUCCESS && !strcmp(text, path);
}

static int is_of_class(io_object_t object, const char *name) {
  io_name_t text;
  return IOObjectGetClass(object, text) == KERN_SUCCESS && !strcmp(text, name) && IOObjectConformsTo(object, name);
}

/** The number of entries, which are released with the iterator. */
static int count_rest(io_iterator_t iterator) {
  int count = 0;
  for (io_object_t entry; (entry = IOIteratorNext(iterator)); count++) {
    IOObjectRelease(entry);
  }
  IOObjectRelease(iterator);
  return count;
}

API int iokit_paths() {
  io_registry_entry_t product = at("IODeviceTree:/product"), same = at("IODeviceTree:/product"), top = at("IODeviceTree:/");
  CHECK(product && product == same && IOObjectIsEqualTo(product, same) && IOObjectGetUserRetainCount(product) == 2);
  CHECK(is_named(product, "product") && is_of_class(product, "IOPlatformDevice"));
  CHECK(is_at(product, DEVICE_TREE, "IODeviceTree:/product") && is_at(product, SERVICE, "IOService:/AppleARMPE/product"));
  CHECK(at("IOService:/AppleARMPE/product") == product && at("IOService:/") == top);
  CHECK(is_at(top, DEVICE_TREE, "IODeviceTree:/") && is_at(top, SERVICE, "IOService:/") && is_of_class(top, "IOPlatformExpertDevice"));
  CHECK(!at("IODeviceTree:/missing") && !at("IODeviceTree:/product/") && !at("/product") && !at("IONone:/product"));

  io_registry_entry_t arm = at("IODeviceTree:/arm-io");
  io_name_t location, name;
  io_string_t path;
  CHECK(IORegistryEntryGetLocationInPlane(arm, DEVICE_TREE, location) == KERN_SUCCESS && IORegistryEntryGetPath(arm, DEVICE_TREE, path) == KERN_SUCCESS);
  CHECK(!strncmp(path, "IODeviceTree:/arm-io@", 21) && !strcmp(path + 21, location) && at(path) == arm);
  CHECK(IORegistryEntryGetLocationInPlane(product, DEVICE_TREE, location) == kIOReturnNotFound);
  CHECK(IORegistryEntryGetNameInPlane(top, DEVICE_TREE, name) == KERN_SUCCESS && !strcmp(name, "device-tree"));

  io_registry_entry_t chosen = at("IODeviceTree:/chosen");
  CHECK(IORegistryEntryInPlane(chosen, DEVICE_TREE) && !IORegistryEntryInPlane(chosen, SERVICE) && IORegistryEntryInPlane(product, SERVICE));
  CHECK(IORegistryEntryGetPath(chosen, SERVICE, path) == kIOReturnBadArgument);

  io_registry_entry_t root = IORegistryGetRootEntry(PORT);
  CHECK(is_named(root, "Root") && is_of_class(root, "IORegistryEntry") && !IORegistryEntryInPlane(root, SERVICE));
  CHECK(IORegistryEntryGetPath(root, SERVICE, path) == kIOReturnBadArgument);
  uint64_t id, other;
  CHECK(IORegistryEntryGetRegistryEntryID(product, &id) == KERN_SUCCESS && IORegistryEntryGetRegistryEntryID(top, &other) == KERN_SUCCESS && id != other);
  return 0;
}

API int iokit_iterators() {
  io_registry_entry_t product = at("IODeviceTree:/product"), root = IORegistryGetRootEntry(PORT), entry;
  io_iterator_t iterator;
  CHECK(IORegistryEntryGetChildIterator(product, DEVICE_TREE, &iterator) == KERN_SUCCESS && is_of_class(iterator, "IOUserIterator"));
  io_registry_entry_t first = IOIteratorNext(iterator);
  CHECK(is_named(first, "camera") && IOIteratorIsValid(iterator));
  while (IOIteratorNext(iterator)) {
  }
  IOIteratorReset(iterator);
  CHECK(IOIteratorNext(iterator) == first);
  CHECK(IOObjectRelease(iterator) == KERN_SUCCESS && IOObjectRelease(iterator) == KERN_INVALID_NAME);

  CHECK(IORegistryEntryGetChildEntry(product, DEVICE_TREE, &entry) == KERN_SUCCESS && entry == first);
  CHECK(IORegistryEntryGetParentEntry(entry, DEVICE_TREE, &entry) == KERN_SUCCESS && entry == product);
  CHECK(IORegistryEntryGetChildEntry(product, SERVICE, &entry) == kIOReturnNoDevice && !entry);
  CHECK(IORegistryEntryGetParentEntry(root, SERVICE, &entry) == kIOReturnNoDevice && !entry);
  CHECK(IORegistryEntryGetChildIterator(product, SERVICE, &iterator) == KERN_SUCCESS && iterator && !count_rest(iterator));
  CHECK(IORegistryEntryGetChildIterator(product, "IONone", &iterator) == KERN_SUCCESS && !iterator);

  // depth first
  CHECK(IORegistryCreateIterator(PORT, DEVICE_TREE, kIORegistryIterateRecursively, &iterator) == KERN_SUCCESS);
  CHECK(IOIteratorNext(iterator) == at("IODeviceTree:/"));
  int after_product = 0;
  while ((entry = IOIteratorNext(iterator)) && !after_product) {
    after_product = entry == product;
  }
  CHECK(after_product && entry == first);
  int rest = count_rest(iterator);
  CHECK(IORegistryCreateIterator(PORT, DEVICE_TREE, 0, &iterator) == KERN_SUCCESS && count_rest(iterator) == 1 && rest > 1);
  CHECK(IORegistryEntryCreateIterator(product, DEVICE_TREE, kIORegistryIterateRecursively | kIORegistryIterateParents, &iterator) == KERN_SUCCESS);
  CHECK(IOIteratorNext(iterator) == at("IODeviceTree:/") && IOIteratorNext(iterator) == root && !IOIteratorNext(iterator));
  return 0;
}

API int iokit_properties() {
  io_registry_entry_t product = at("IODeviceTree:/product"), first;
  CFDataRef name = IORegistryEntryCreateCFProperty(product, CFSTR("name"), NULL, 0);
  CHECK(name && CFGetTypeID(name) == CFDataGetTypeID() && CFDataGetLength(name) == 8 && !strcmp((const char *) CFDataGetBytePtr(name), "product"));
  CHECK(!IORegistryEntryCreateCFProperty(product, CFSTR("missing"), NULL, 0));
  CFMutableDictionaryRef properties;
  CHECK(IORegistryEntryCreateCFProperties(product, &properties, NULL, 0) == KERN_SUCCESS && CFEqual(CFDictionaryGetValue(properties, CFSTR("name")), name));
  CHECK(!CFDictionaryGetValue(properties, CFSTR("IORegistryEntryName")) && !CFDictionaryGetValue(properties, CFSTR("IOObjectClass")));
  CFDictionarySetValue(properties, CFSTR("name"), kCFBooleanTrue);
  CHECK(CFEqual(IORegistryEntryCreateCFProperty(product, CFSTR("name"), NULL, 0), name));

  // of others only when asked to
  CFStringRef model = CFSTR("model");
  CHECK(!IORegistryEntrySearchCFProperty(product, DEVICE_TREE, model, NULL, 0));
  CHECK(!IORegistryEntrySearchCFProperty(product, DEVICE_TREE, model, NULL, kIORegistryIterateParents));
  CFTypeRef found = IORegistryEntrySearchCFProperty(product, DEVICE_TREE, model, NULL, kIORegistryIterateRecursively | kIORegistryIterateParents);
  CHECK(found && CFEqual(found, IORegistryEntryCreateCFProperty(at("IODeviceTree:/"), model, NULL, 0)));
  CHECK(IORegistryEntryGetChildEntry(product, DEVICE_TREE, &first) == KERN_SUCCESS);
  CHECK(!CFEqual(IORegistryEntryCreateCFProperty(first, CFSTR("name"), NULL, 0), name));
  CHECK(CFEqual(IORegistryEntrySearchCFProperty(product, DEVICE_TREE, CFSTR("name"), NULL, kIORegistryIterateRecursively), name));

  io_struct_inband_t buffer;
  uint32_t size = sizeof buffer;
  CHECK(IORegistryEntryGetProperty(product, "name", buffer, &size) == KERN_SUCCESS && size == 8 && !strcmp(buffer, "product"));
  size = 2;
  CHECK(IORegistryEntryGetProperty(product, "name", buffer, &size) == kIOReturnIPCError && size == 2);
  CHECK(IORegistryEntryGetProperty(product, "missing", buffer, &size) == kIOReturnNoResources);
  return 0;
}

static io_service_t find(CFMutableDictionaryRef matching) {
  return IOServiceGetMatchingService(PORT, matching);
}

static CFMutableDictionaryRef matching(CFStringRef key, CFTypeRef value) {
  CFMutableDictionaryRef dictionary = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFDictionarySetValue(dictionary, key, value);
  return dictionary;
}

API int iokit_matching() {
  io_service_t expert = at("IOService:/"), product = at("IODeviceTree:/product");
  CHECK(find(IOServiceMatching("IOPlatformExpertDevice")) == expert && find(IOServiceNameMatching("product")) == product);
  CHECK(find(IOServiceNameMatching("device-tree")) == expert); // as the device tree calls it
  CHECK(!find(IOServiceMatching("IOThing")) && !find(IOServiceNameMatching("thing")) && !find(NULL));
  CHECK(!find(IOServiceNameMatching("chosen"))); // which is no service
  CHECK(find(matching(CFSTR("IOPathMatch"), CFSTR("IODeviceTree:/product"))) == product);
  CHECK(find(IOOpenFirmwarePathMatching(PORT, 0, "/product")) == product);
  uint64_t id;
  CHECK(IORegistryEntryGetRegistryEntryID(product, &id) == KERN_SUCCESS && find(IORegistryEntryIDMatching(id)) == product);

  CFMutableDictionaryRef both = IOServiceMatching("IOPlatformDevice");
  CFDictionarySetValue(both, CFSTR("IONameMatch"), CFSTR("product"));
  CHECK(find(both) == product);
  both = IOServiceMatching("IOPlatformExpertDevice");
  CFDictionarySetValue(both, CFSTR("IONameMatch"), CFSTR("product"));
  CHECK(!find(both));
  const void *names[] = {CFSTR("thing"), CFSTR("product")};
  CFArrayRef array = CFArrayCreate(NULL, names, 2, &kCFTypeArrayCallBacks);
  CHECK(find(matching(CFSTR("IONameMatch"), array)) == product);

  CFTypeRef serial = IORegistryEntryCreateCFProperty(expert, CFSTR("IOPlatformSerialNumber"), NULL, 0);
  CHECK(serial && CFGetTypeID(serial) == CFStringGetTypeID());
  CFMutableDictionaryRef property = matching(CFSTR("IOPlatformSerialNumber"), serial);
  CHECK(find(matching(CFSTR("IOPropertyMatch"), property)) == expert);
  CFDictionarySetValue(property, CFSTR("IOPlatformSerialNumber"), CFSTR("other"));
  CHECK(!find(matching(CFSTR("IOPropertyMatch"), property)));
  both = IOServiceMatching("IOPlatformExpertDevice");
  CFDictionarySetValue(both, CFSTR("thing"), CFSTR("thing"));
  CHECK(find(both) == expert); // a key that nobody knows does not matter

  io_iterator_t iterator = 7;
  CHECK(IOServiceGetMatchingServices(PORT, NULL, &iterator) == kIOReturnBadArgument && iterator == 7);
  CHECK(IOServiceGetMatchingServices(PORT, IOServiceMatching("IOThing"), &iterator) == KERN_SUCCESS && !iterator);
  CHECK(IOServiceGetMatchingServices(PORT, IOServiceMatching("IOPlatformExpertDevice"), &iterator) == KERN_SUCCESS && count_rest(iterator) == 1);

  io_service_t network = find(IOBSDNameMatching(PORT, 0, "en0"));
  CHECK(network && IOObjectConformsTo(network, "IOService") && !find(IOBSDNameMatching(PORT, 0, "en99")));
  CFDataRef mac = IORegistryEntrySearchCFProperty(network, SERVICE, CFSTR("IOMACAddress"), NULL, kIORegistryIterateRecursively | kIORegistryIterateParents);
  CHECK(mac && CFDataGetLength(mac) == 6);
  boolean_t matches;
  CHECK(IOServiceMatchPropertyTable(product, IOServiceNameMatching("product"), &matches) == KERN_SUCCESS && matches);
  CHECK(IOServiceMatchPropertyTable(product, IOServiceNameMatching("camera"), &matches) == KERN_SUCCESS && !matches);
  return 0;
}

API int iokit_objects() {
  io_registry_entry_t expert = find(IOServiceMatching("IOPlatformExpertDevice"));
  CHECK(IOObjectConformsTo(expert, "IOService") && IOObjectConformsTo(expert, "IORegistryEntry") && IOObjectConformsTo(expert, "OSObject"));
  CHECK(!IOObjectConformsTo(expert, "IOPlatformDevice"));
  CFStringRef class = IOObjectCopyClass(expert);
  CHECK(CFEqual(class, CFSTR("IOPlatformExpertDevice")) && CFEqual(IOObjectCopySuperclassForClass(class), CFSTR("IOService")));
  CHECK(!IOObjectCopySuperclassForClass(CFSTR("IOThing")) && !IOObjectCopySuperclassForClass(CFSTR("OSObject")));

  io_name_t name;
  CFMutableDictionaryRef properties;
  CHECK(IOObjectRetain(expert) == KERN_SUCCESS && IOObjectGetUserRetainCount(expert) == 2);
  CHECK(IOObjectRelease(expert) == KERN_SUCCESS && IOObjectRelease(expert) == KERN_SUCCESS);
  CHECK(IORegistryEntryGetName(expert, name) == MACH_SEND_INVALID_DEST && IOObjectRelease(expert) == KERN_INVALID_NAME);
  CHECK(IOObjectRetain(IO_OBJECT_NULL) == KERN_SUCCESS && IOObjectRelease(IO_OBJECT_NULL) == KERN_SUCCESS);
  CHECK(IORegistryEntryGetName(IO_OBJECT_NULL, name) == MACH_SEND_INVALID_DEST && IOObjectGetClass(IO_OBJECT_NULL, name) == MACH_SEND_INVALID_DEST);
  CHECK(IORegistryEntryCreateCFProperties(IO_OBJECT_NULL, &properties, NULL, 0) == MACH_SEND_INVALID_DEST && !IOIteratorNext(IO_OBJECT_NULL));

  mach_port_t port;
  CHECK(IOMasterPort(MACH_PORT_NULL, &port) == KERN_SUCCESS && port && !kIOMasterPortDefault);
  CHECK(IOServiceGetMatchingService(port, IOServiceNameMatching("product")) == at("IODeviceTree:/product"));
  return 0;
}

static void *ask(void *argument) {
  long failures = 0;
  for (int i = 0; i < 50; i++) {
    io_registry_entry_t product = at("IODeviceTree:/product");
    failures += !is_named(product, "product") || IOObjectRelease(product) != KERN_SUCCESS;
  }
  return (void *) failures;
}

API int iokit_threads() {
  pthread_t threads[3];
  for (int i = 0; i < 3; i++) {
    CHECK(pthread_create(&threads[i], NULL, ask, NULL) == 0);
  }
  for (int i = 0; i < 3; i++) {
    void *failures;
    CHECK(pthread_join(threads[i], &failures) == 0 && !failures);
  }
  return 0;
}

static void matched(void *context, io_iterator_t iterator) {
}

API int iokit_services() {
  io_service_t product = at("IODeviceTree:/product");
  io_connect_t connect = 7;
  CHECK(IOServiceOpen(product, mach_task_self(), 0, &connect) == kIOReturnUnsupported && !connect);
  CHECK(IOServiceClose(IO_OBJECT_NULL) == MACH_SEND_INVALID_DEST);
  size_t size = 0;
  CHECK(IOConnectCallStructMethod(IO_OBJECT_NULL, 1, NULL, 0, NULL, &size) == MACH_SEND_INVALID_DEST);

  IONotificationPortRef notify = IONotificationPortCreate(PORT);
  CFRunLoopSourceRef source = IONotificationPortGetRunLoopSource(notify);
  CHECK(source && IONotificationPortGetRunLoopSource(notify) == source && IONotificationPortGetMachPort(notify));
  CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
  io_iterator_t iterator;
  io_service_t expert = at("IOService:/");
  CHECK(IOServiceAddMatchingNotification(notify, kIOMatchedNotification, IOServiceMatching("IOPlatformExpertDevice"), matched, NULL, &iterator) == KERN_SUCCESS);
  CHECK(IOIteratorNext(iterator) == expert && !IOIteratorNext(iterator));
  CHECK(IOServiceAddMatchingNotification(notify, kIOTerminatedNotification, IOServiceMatching("IOPlatformExpertDevice"), matched, NULL, &iterator) == KERN_SUCCESS);
  CHECK(!IOIteratorNext(iterator));
  CHECK(CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.01, false) == kCFRunLoopRunTimedOut);
  IONotificationPortDestroy(notify);
  return 0;
}

API int iokit_power() {
  CFTypeRef info = IOPSCopyPowerSourcesInfo();
  CFArrayRef list = IOPSCopyPowerSourcesList(info);
  CHECK(CFArrayGetCount(list) == 1); // a Mac needs a battery for this
  CFDictionaryRef source = IOPSGetPowerSourceDescription(info, CFArrayGetValueAtIndex(list, 0));
  CHECK(CFEqual(CFDictionaryGetValue(source, CFSTR("Type")), CFSTR("InternalBattery")) && CFDictionaryGetValue(source, CFSTR("Is Present")) == kCFBooleanTrue);
  CHECK(CFEqual(CFDictionaryGetValue(source, CFSTR("Power Source State")), IOPSGetProvidingPowerSourceType(info)));
  int current, max;
  CHECK(CFNumberGetValue(CFDictionaryGetValue(source, CFSTR("Current Capacity")), kCFNumberIntType, &current));
  CHECK(CFNumberGetValue(CFDictionaryGetValue(source, CFSTR("Max Capacity")), kCFNumberIntType, &max) && current > 0 && current <= max);
  return 0;
}

// What a Mac does not have
API int iokit_phone() {
#if TARGET_OS_IPHONE
  CFDataRef model = IORegistryEntryCreateCFProperty(at("IOService:/N53AP"), CFSTR("model"), NULL, 0);
  CHECK(!model); // as / is the entry itself
  model = IORegistryEntryCreateCFProperty(at("IOService:/"), CFSTR("model"), NULL, 0);
  CHECK(model && !strcmp((const char *) CFDataGetBytePtr(model), "iPhone6,2"));
  io_service_t charger = find(IOServiceMatching("AppleARMPMUCharger"));
  CHECK(is_at(charger, SERVICE, "IOService:/AppleARMPE/charger/AppleARMPMUCharger") && IOObjectConformsTo(charger, "IOPMPowerSource"));
#endif
  return 0;
}
