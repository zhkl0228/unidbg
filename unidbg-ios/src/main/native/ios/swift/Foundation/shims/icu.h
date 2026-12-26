#include <stdint.h>

/*
 * What Foundation uses of ICU, for which the SDK has no headers. The functions are those of ICU 51, which iOS 7.1 has.
 */

typedef uint16_t UChar;
typedef int8_t UBool;

typedef enum {
    U_USING_DEFAULT_WARNING = -127,
    U_ZERO_ERROR = 0,
    U_BUFFER_OVERFLOW_ERROR = 15,
} UErrorCode;

typedef struct UEnumeration UEnumeration;
const char *uenum_next(UEnumeration *enumeration, int32_t *length, UErrorCode *status);
void uenum_close(UEnumeration *enumeration);

/* locales */

enum { ULOC_FULLNAME_CAPACITY_VALUE = 157, ULOC_KEYWORD_AND_VALUES_CAPACITY_VALUE = 100 };
static const int32_t ULOC_FULLNAME_CAPACITY = ULOC_FULLNAME_CAPACITY_VALUE;
static const int32_t ULOC_KEYWORD_AND_VALUES_CAPACITY = ULOC_KEYWORD_AND_VALUES_CAPACITY_VALUE;

typedef enum {
    ULOC_LAYOUT_LTR = 0,
    ULOC_LAYOUT_RTL = 1,
    ULOC_LAYOUT_TTB = 2,
    ULOC_LAYOUT_BTT = 3,
    ULOC_LAYOUT_UNKNOWN,
} ULayoutType;

int32_t uloc_getLanguage(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_getScript(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_getCountry(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_getVariant(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_getParent(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_getBaseName(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_canonicalize(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_addLikelySubtags(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_minimizeSubtags(const char *locale, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_getKeywordValue(const char *locale, const char *keyword, char *result, int32_t capacity, UErrorCode *status);
int32_t uloc_toLanguageTag(const char *locale, char *result, int32_t capacity, UBool strict, UErrorCode *status);
UEnumeration *uloc_openKeywords(const char *locale, UErrorCode *status);
ULayoutType uloc_getCharacterOrientation(const char *locale, UErrorCode *status);
ULayoutType uloc_getLineOrientation(const char *locale, UErrorCode *status);
const char *uloc_getISO3Language(const char *locale);
const char *const *uloc_getISOLanguages(void);
const char *const *uloc_getISOCountries(void);

/* regions */

typedef enum { URGN_UNKNOWN, URGN_TERRITORY, URGN_WORLD, URGN_CONTINENT, URGN_SUBCONTINENT, URGN_GROUPING, URGN_DEPRECATED } URegionType;
typedef struct URegion URegion;
const URegion *uregion_getRegionFromCode(const char *code, UErrorCode *status);
const char *uregion_getRegionCode(const URegion *region);
URegionType uregion_getType(const URegion *region);
UEnumeration *uregion_getAvailable(URegionType type, UErrorCode *status);
const URegion *uregion_getContainingRegion(const URegion *region);
const URegion *uregion_getContainingRegionOfType(const URegion *region, URegionType type);
UEnumeration *uregion_getContainedRegions(const URegion *region, UErrorCode *status);
UEnumeration *uregion_getContainedRegionsOfType(const URegion *region, URegionType type, UErrorCode *status);

/* scripts, collations, currencies, calendars */

typedef enum { USCRIPT_INVALID_CODE = -1, USCRIPT_CODE_LIMIT = 167 } UScriptCode;
int32_t uscript_getCode(const char *name, UScriptCode *codes, int32_t capacity, UErrorCode *status);

UEnumeration *ucol_getKeywordValues(const char *keyword, UErrorCode *status);
UEnumeration *ucol_getKeywordValuesForLocale(const char *keyword, const char *locale, UBool commonlyUsed, UErrorCode *status);

typedef enum { UCURR_ALL = INT32_MAX, UCURR_COMMON = 1, UCURR_NON_DEPRECATED = 4 } UCurrCurrencyType;
int32_t ucurr_getNumericCode(const UChar *currency);
int32_t ucurr_forLocale(const char *locale, UChar *result, int32_t capacity, UErrorCode *status);
UEnumeration *ucurr_openISOCurrencies(uint32_t type, UErrorCode *status);

typedef enum { UCAL_DEFAULT = 0 } UCalendarType;
typedef enum { UCAL_LENIENT, UCAL_FIRST_DAY_OF_WEEK } UCalendarAttribute;
typedef struct UCalendar UCalendar;
UCalendar *ucal_open(const UChar *zone, int32_t length, const char *locale, UCalendarType type, UErrorCode *status);
int32_t ucal_getAttribute(const UCalendar *calendar, UCalendarAttribute attribute);
void ucal_close(UCalendar *calendar);

/* numbering systems, see numbering.cpp */

typedef struct UNumberingSystem UNumberingSystem;
UNumberingSystem *unumsys_open(const char *locale, UErrorCode *status);
UEnumeration *unumsys_openAvailableNames(UErrorCode *status);
const char *unumsys_getName(const UNumberingSystem *system);
void unumsys_close(UNumberingSystem *system);

/* domain names */

typedef struct UIDNA UIDNA;
typedef struct {
    int16_t size;
    UBool isTransitionalDifferent;
    UBool reservedB3;
    uint32_t errors;
    int32_t reservedI2;
    int32_t reservedI3;
} UIDNAInfo;
UIDNA *uidna_openUTS46(uint32_t options, UErrorCode *status);
int32_t uidna_nameToASCII_UTF8(const UIDNA *idna, const char *name, int32_t length, char *result, int32_t capacity, UIDNAInfo *info, UErrorCode *status);
void uidna_close(UIDNA *idna);
