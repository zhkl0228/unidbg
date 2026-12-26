extern "C" {
#include "icu.h"
}

/*
 * ICU has had functions in C for the numbering systems since version 52. That of iOS 7.1 has the classes in C++ behind them only.
 */

namespace icu {
class StringEnumeration;

class Locale {
public:
    static Locale createFromName(const char *name);
    virtual ~Locale();
private:
    char content[1024]; // more than any version needs
};

class NumberingSystem {
public:
    static NumberingSystem *createInstance(const Locale &locale, UErrorCode &status);
    static StringEnumeration *getAvailableNames(UErrorCode &status);
    const char *getName();
    virtual ~NumberingSystem();
};
}

#pragma GCC visibility push(hidden)

extern "C" {
UEnumeration *uenum_openFromStringEnumeration(icu::StringEnumeration *adopted, UErrorCode *status);

UNumberingSystem *unumsys_open(const char *locale, UErrorCode *status) {
    return reinterpret_cast<UNumberingSystem *>(icu::NumberingSystem::createInstance(icu::Locale::createFromName(locale), *status));
}

UEnumeration *unumsys_openAvailableNames(UErrorCode *status) {
    return uenum_openFromStringEnumeration(icu::NumberingSystem::getAvailableNames(*status), status);
}

const char *unumsys_getName(const UNumberingSystem *system) {
    return reinterpret_cast<icu::NumberingSystem *>(const_cast<UNumberingSystem *>(system))->getName();
}

void unumsys_close(UNumberingSystem *system) {
    delete reinterpret_cast<icu::NumberingSystem *>(system);
}
}
