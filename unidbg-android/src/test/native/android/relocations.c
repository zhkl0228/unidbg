#include <stdint.h>
#include <sys/system_properties.h>

// Relocations with and without a symbol that a library has, for RelocationsTest

extern int missing_function(int value);
extern int weak_function(int value) __attribute__((weak));

int call_missing(int value) {
  return missing_function(value) + 1;
}

int call_nothing(int value) {
  return value + 1;
}

// Functions whose addresses are only decoded for a call: the relocations have an addend
#define KEY 0x6601155
static char *volatile encoded_get = (char *) __system_property_get - KEY;
static char *volatile encoded_own = (char *) call_nothing - KEY;
static char *volatile encoded_weak = (char *) weak_function - KEY;

int call_encoded(const char *name, char *value) {
  return ((int (*)(const char *, char *)) (encoded_get + KEY))(name, value);
}

int call_encoded_own(int value) {
  return ((int (*)(int)) (encoded_own + KEY))(value);
}

int is_weak_there() {
  return (uintptr_t) encoded_weak + KEY != 0; // a compiler takes a pointer with an offset for not NULL
}
