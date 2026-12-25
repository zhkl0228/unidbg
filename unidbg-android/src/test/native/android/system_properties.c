// Reads system properties, for SystemPropertyTest, whose provider has the values that are checked here: each digit of a
// number tells whether something was right.
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/system_properties.h>

int get_value() {
  char value[PROP_VALUE_MAX];
  int result = __system_property_get("ro.product.model", value) == 5 && strcmp(value, "Pixel") == 0;
  result = result * 10 + (__system_property_get("test.added", value) == 4 && strcmp(value, "here") == 0);
  result = result * 10 + (__system_property_get("ro.build.version.sdk", value) == 2 && atoi(value) >= 19); // the system's own
  return result * 10 + (__system_property_get("test.missing", value) == 0 && value[0] == 0);
}

static int reads(const char *key, const char *expected) {
  const prop_info *info = __system_property_find(key);
  char name[PROP_NAME_MAX], value[PROP_VALUE_MAX];
  return info != NULL && __system_property_read(info, name, value) == (int) strlen(expected) && strcmp(name, key) == 0 &&
      strcmp(value, expected) == 0 && __system_property_read(info, NULL, value) == (int) strlen(expected);
}

int find_value() {
  char sdk[PROP_VALUE_MAX];
  __system_property_get("ro.build.version.sdk", sdk);
  int result = reads("ro.product.model", "Pixel");
  result = result * 10 + reads("test.added", "here");
  result = result * 10 + reads("ro.build.version.sdk", sdk);
  result = result * 10 + (__system_property_find("test.added") == __system_property_find("test.added"));
  return result * 10 + (__system_property_find("test.missing") == NULL);
}

struct property {
  int calls;
  char name[100], value[200];
  uint32_t serial;
};

static void on_property(void *cookie, const char *name, const char *value, uint32_t serial) {
  struct property *property = cookie;
  property->calls++;
  strcpy(property->name, name);
  strcpy(property->value, value);
  property->serial = serial;
}

static int calls_back(const char *name, const char *expected) {
  void *library = dlopen("libsystemproperties.so", RTLD_NOW); // the virtual module for a libc without the function
  void (*read_callback)(const prop_info *, void (*)(void *, const char *, const char *, uint32_t), void *) =
      dlsym(library == NULL ? RTLD_DEFAULT : library, "__system_property_read_callback");
  struct property property = {0};
  read_callback(__system_property_find(name), on_property, &property);
  return property.calls == 1 && strcmp(property.name, name) == 0 && strcmp(property.value, expected) == 0 &&
      (strlen(expected) >= PROP_VALUE_MAX || property.serial >> 24 == strlen(expected));
}

int read_callback() {
  char sdk[PROP_VALUE_MAX];
  __system_property_get("ro.build.version.sdk", sdk);
  int result = calls_back("ro.product.model", "Pixel");
  result = result * 10 + calls_back("test.added", "here");
  return result * 10 + calls_back("ro.build.version.sdk", sdk);
}

// Since Android 8.
int long_value() {
  char expected[151], value[PROP_VALUE_MAX];
  memset(expected, 'x', 150);
  expected[150] = 0;
  const char *message = "Must use __system_property_read_callback() to read";
  int result = calls_back("ro.test.long", expected);
  result = result * 10 + (__system_property_get("ro.test.long", value) == (int) strlen(message) && strcmp(value, message) == 0);
  return result * 10 + reads("ro.test.long", message);
}
