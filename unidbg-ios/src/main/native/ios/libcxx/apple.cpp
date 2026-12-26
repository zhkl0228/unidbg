// What the libc++ of Apple has on top of that of LLVM: the operators new and delete that get a descriptor of the type, which
// the compiler of Xcode calls for a deployment target of iOS 17 and later, and the function that logs a failed check.
// LLVM has some of the operators in libcxxabi/src/vendor/apple/shims.cpp for its tests, partly with another order of arguments.

#include <cstddef>
#include <new>
#include <syslog.h>

namespace std {
enum class __type_descriptor_t : unsigned long long;

inline namespace __1 {
__attribute__((visibility("default"))) void __internal_log_hardening_failure(const char *message) noexcept {
  syslog(LOG_ERR, "%s", message);
}
}
}

using type_t = std::__type_descriptor_t;
using std::align_val_t;
using std::nothrow_t;
using std::size_t;

#define API __attribute__((visibility("default")))

API void *operator new(size_t size, type_t) { return ::operator new(size); }
API void *operator new(size_t size, type_t, const nothrow_t &tag) noexcept { return ::operator new(size, tag); }
API void *operator new(size_t size, type_t, align_val_t align) { return ::operator new(size, align); }
API void *operator new(size_t size, type_t, align_val_t align, const nothrow_t &tag) noexcept { return ::operator new(size, align, tag); }

API void *operator new[](size_t size, type_t) { return ::operator new[](size); }
API void *operator new[](size_t size, type_t, const nothrow_t &tag) noexcept { return ::operator new[](size, tag); }
API void *operator new[](size_t size, type_t, align_val_t align) { return ::operator new[](size, align); }
API void *operator new[](size_t size, type_t, align_val_t align, const nothrow_t &tag) noexcept { return ::operator new[](size, align, tag); }

API void operator delete(void *p, type_t) noexcept { ::operator delete(p); }
API void operator delete(void *p, type_t, const nothrow_t &tag) noexcept { ::operator delete(p, tag); }
API void operator delete(void *p, type_t, size_t size) noexcept { ::operator delete(p, size); }
API void operator delete(void *p, type_t, align_val_t align) noexcept { ::operator delete(p, align); }
API void operator delete(void *p, type_t, align_val_t align, const nothrow_t &tag) noexcept { ::operator delete(p, align, tag); }
API void operator delete(void *p, type_t, size_t size, align_val_t align) noexcept { ::operator delete(p, size, align); }

API void operator delete[](void *p, type_t) noexcept { ::operator delete[](p); }
API void operator delete[](void *p, type_t, const nothrow_t &tag) noexcept { ::operator delete[](p, tag); }
API void operator delete[](void *p, type_t, size_t size) noexcept { ::operator delete[](p, size); }
API void operator delete[](void *p, type_t, align_val_t align) noexcept { ::operator delete[](p, align); }
API void operator delete[](void *p, type_t, align_val_t align, const nothrow_t &tag) noexcept { ::operator delete[](p, align, tag); }
API void operator delete[](void *p, type_t, size_t size, align_val_t align) noexcept { ::operator delete[](p, size, align); }
