#import <CoreGraphics/CoreGraphics.h>
#import <math.h>
#import <stdlib.h>
#import "../cf_object.h"
#import "spng.h"

// Colors, images and what draws them into the memory of a bitmap. What a device gives was sampled with macOS.

#pragma mark - Geometry

// Inline functions in the SDK, but a target may be linked to them
#undef CGPointEqualToPoint
#undef CGSizeEqualToSize
#undef CGAffineTransformMake
#undef CGPointApplyAffineTransform
#undef CGSizeApplyAffineTransform

const CGPoint CGPointZero = {0, 0};
const CGSize CGSizeZero = {0, 0};
const CGRect CGRectZero = {{0, 0}, {0, 0}};
const CGRect CGRectNull = {{INFINITY, INFINITY}, {0, 0}};
const CGRect CGRectInfinite = {{-CGFLOAT_MAX / 2, -CGFLOAT_MAX / 2}, {CGFLOAT_MAX, CGFLOAT_MAX}};
const CGAffineTransform CGAffineTransformIdentity = {1, 0, 0, 1, 0, 0};

CGFloat CGRectGetWidth(CGRect rect) {
  return fabs(rect.size.width);
}

CGFloat CGRectGetHeight(CGRect rect) {
  return fabs(rect.size.height);
}

CGFloat CGRectGetMinX(CGRect rect) {
  return CGRectStandardize(rect).origin.x;
}

CGFloat CGRectGetMidX(CGRect rect) {
  return rect.origin.x + rect.size.width / 2;
}

CGFloat CGRectGetMaxX(CGRect rect) {
  rect = CGRectStandardize(rect);
  return rect.origin.x + rect.size.width;
}

CGFloat CGRectGetMinY(CGRect rect) {
  return CGRectStandardize(rect).origin.y;
}

CGFloat CGRectGetMidY(CGRect rect) {
  return rect.origin.y + rect.size.height / 2;
}

CGFloat CGRectGetMaxY(CGRect rect) {
  rect = CGRectStandardize(rect);
  return rect.origin.y + rect.size.height;
}

bool CGPointEqualToPoint(CGPoint one, CGPoint other) {
  return one.x == other.x && one.y == other.y;
}

bool CGSizeEqualToSize(CGSize one, CGSize other) {
  return one.width == other.width && one.height == other.height;
}

bool CGRectEqualToRect(CGRect one, CGRect other) {
  one = CGRectStandardize(one);
  other = CGRectStandardize(other);
  return CGPointEqualToPoint(one.origin, other.origin) && CGSizeEqualToSize(one.size, other.size);
}

bool CGRectIsNull(CGRect rect) {
  return rect.origin.x == INFINITY || rect.origin.y == INFINITY;
}

bool CGRectIsEmpty(CGRect rect) {
  return CGRectIsNull(rect) || rect.size.width == 0 || rect.size.height == 0;
}

bool CGRectIsInfinite(CGRect rect) {
  return CGRectEqualToRect(rect, CGRectInfinite);
}

/** The same rectangle without a negative width or height. */
CGRect CGRectStandardize(CGRect rect) {
  if (CGRectIsNull(rect)) {
    return CGRectNull;
  }
  if (rect.size.width < 0) {
    rect.origin.x += rect.size.width;
    rect.size.width = -rect.size.width;
  }
  if (rect.size.height < 0) {
    rect.origin.y += rect.size.height;
    rect.size.height = -rect.size.height;
  }
  return rect;
}

static CGRect rectOfEdges(CGFloat minX, CGFloat minY, CGFloat maxX, CGFloat maxY) {
  return CGRectMake(minX, minY, maxX - minX, maxY - minY);
}

CGRect CGRectIntegral(CGRect rect) {
  if (CGRectIsNull(rect)) {
    return rect;
  }
  return rectOfEdges(floor(CGRectGetMinX(rect)), floor(CGRectGetMinY(rect)), ceil(CGRectGetMaxX(rect)), ceil(CGRectGetMaxY(rect)));
}

void CGRectDivide(CGRect rect, CGRect *slice, CGRect *remainder, CGFloat amount, CGRectEdge edge) {
  CGFloat minX = CGRectGetMinX(rect), minY = CGRectGetMinY(rect), maxX = CGRectGetMaxX(rect), maxY = CGRectGetMaxY(rect);
  CGRect ignored;
  slice = slice ?: &ignored;
  remainder = remainder ?: &ignored;
  if (CGRectIsNull(rect)) {
    *slice = *remainder = CGRectNull;
    return;
  }
  amount = fmax(0, fmin(amount, edge == CGRectMinXEdge || edge == CGRectMaxXEdge ? maxX - minX : maxY - minY));
  switch (edge) {
    case CGRectMinXEdge:
      *slice = rectOfEdges(minX, minY, minX + amount, maxY);
      *remainder = rectOfEdges(minX + amount, minY, maxX, maxY);
      break;
    case CGRectMaxXEdge:
      *slice = rectOfEdges(maxX - amount, minY, maxX, maxY);
      *remainder = rectOfEdges(minX, minY, maxX - amount, maxY);
      break;
    case CGRectMinYEdge:
      *slice = rectOfEdges(minX, minY, maxX, minY + amount);
      *remainder = rectOfEdges(minX, minY + amount, maxX, maxY);
      break;
    case CGRectMaxYEdge:
      *slice = rectOfEdges(minX, maxY - amount, maxX, maxY);
      *remainder = rectOfEdges(minX, minY, maxX, maxY - amount);
      break;
  }
}

static CFDictionaryRef dictionaryOf(CFIndex count, const CFStringRef names[], const CGFloat values[]) {
  CFNumberRef numbers[count];
  for (CFIndex i = 0; i < count; i++) {
    numbers[i] = CFNumberCreate(NULL, kCFNumberCGFloatType, &values[i]);
  }
  CFDictionaryRef dictionary = CFDictionaryCreate(NULL, (const void **) names, (const void **) numbers, count,
                                                  &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  for (CFIndex i = 0; i < count; i++) {
    CFRelease(numbers[i]);
  }
  return dictionary;
}

static bool valuesOf(CFDictionaryRef dictionary, CFIndex count, const CFStringRef names[], CGFloat values[]) {
  for (CFIndex i = 0; i < count; i++) {
    CFTypeRef number = dictionary ? CFDictionaryGetValue(dictionary, names[i]) : NULL;
    if (!number || CFGetTypeID(number) != CFNumberGetTypeID()) {
      return false;
    }
    CFNumberGetValue(number, kCFNumberCGFloatType, &values[i]);
  }
  return true;
}

static const CFStringRef pointNames[] = {CFSTR("X"), CFSTR("Y")}, sizeNames[] = {CFSTR("Width"), CFSTR("Height")};
static const CFStringRef rectNames[] = {CFSTR("X"), CFSTR("Y"), CFSTR("Width"), CFSTR("Height")};

CFDictionaryRef CGPointCreateDictionaryRepresentation(CGPoint point) {
  return dictionaryOf(2, pointNames, (CGFloat[]) {point.x, point.y});
}

CFDictionaryRef CGSizeCreateDictionaryRepresentation(CGSize size) {
  return dictionaryOf(2, sizeNames, (CGFloat[]) {size.width, size.height});
}

CFDictionaryRef CGRectCreateDictionaryRepresentation(CGRect rect) {
  return dictionaryOf(4, rectNames, (CGFloat[]) {rect.origin.x, rect.origin.y, rect.size.width, rect.size.height});
}

bool CGPointMakeWithDictionaryRepresentation(CFDictionaryRef dictionary, CGPoint *point) {
  CGFloat values[2];
  if (!valuesOf(dictionary, 2, pointNames, values)) {
    return false;
  }
  *point = CGPointMake(values[0], values[1]);
  return true;
}

bool CGSizeMakeWithDictionaryRepresentation(CFDictionaryRef dictionary, CGSize *size) {
  CGFloat values[2];
  if (!valuesOf(dictionary, 2, sizeNames, values)) {
    return false;
  }
  *size = CGSizeMake(values[0], values[1]);
  return true;
}

bool CGRectMakeWithDictionaryRepresentation(CFDictionaryRef dictionary, CGRect *rect) {
  CGFloat values[4];
  if (!valuesOf(dictionary, 4, rectNames, values)) {
    return false;
  }
  *rect = CGRectMake(values[0], values[1], values[2], values[3]);
  return true;
}

CGRect CGRectOffset(CGRect rect, CGFloat dx, CGFloat dy) {
  rect = CGRectStandardize(rect);
  return CGRectMake(rect.origin.x + dx, rect.origin.y + dy, rect.size.width, rect.size.height);
}

CGRect CGRectInset(CGRect rect, CGFloat dx, CGFloat dy) {
  rect = CGRectStandardize(rect);
  rect = CGRectMake(rect.origin.x + dx, rect.origin.y + dy, rect.size.width - 2 * dx, rect.size.height - 2 * dy);
  return rect.size.width < 0 || rect.size.height < 0 ? CGRectNull : rect;
}

CGRect CGRectIntersection(CGRect one, CGRect other) {
  if (CGRectIsNull(one) || CGRectIsNull(other)) {
    return CGRectNull;
  }
  CGFloat minX = fmax(CGRectGetMinX(one), CGRectGetMinX(other)), minY = fmax(CGRectGetMinY(one), CGRectGetMinY(other));
  CGFloat maxX = fmin(CGRectGetMaxX(one), CGRectGetMaxX(other)), maxY = fmin(CGRectGetMaxY(one), CGRectGetMaxY(other));
  return maxX < minX || maxY < minY ? CGRectNull : rectOfEdges(minX, minY, maxX, maxY);
}

CGRect CGRectUnion(CGRect one, CGRect other) {
  if (CGRectIsNull(one)) {
    return other;
  }
  if (CGRectIsNull(other)) {
    return one;
  }
  return rectOfEdges(fmin(CGRectGetMinX(one), CGRectGetMinX(other)), fmin(CGRectGetMinY(one), CGRectGetMinY(other)),
    fmax(CGRectGetMaxX(one), CGRectGetMaxX(other)), fmax(CGRectGetMaxY(one), CGRectGetMaxY(other)));
}

bool CGRectIntersectsRect(CGRect one, CGRect other) {
  return !CGRectIsEmpty(CGRectIntersection(one, other));
}

bool CGRectContainsPoint(CGRect rect, CGPoint point) {
  return !CGRectIsEmpty(rect) && point.x >= CGRectGetMinX(rect) && point.x < CGRectGetMaxX(rect) && point.y >= CGRectGetMinY(rect) && point.y < CGRectGetMaxY(rect);
}

bool CGRectContainsRect(CGRect rect, CGRect inner) {
  return CGRectEqualToRect(CGRectUnion(rect, inner), rect);
}

CGAffineTransform CGAffineTransformMake(CGFloat a, CGFloat b, CGFloat c, CGFloat d, CGFloat tx, CGFloat ty) {
  return (CGAffineTransform) {a, b, c, d, tx, ty};
}

CGAffineTransform CGAffineTransformMakeTranslation(CGFloat tx, CGFloat ty) {
  return CGAffineTransformMake(1, 0, 0, 1, tx, ty);
}

CGAffineTransform CGAffineTransformMakeScale(CGFloat sx, CGFloat sy) {
  return CGAffineTransformMake(sx, 0, 0, sy, 0, 0);
}

CGAffineTransform CGAffineTransformMakeRotation(CGFloat angle) {
  return CGAffineTransformMake(cos(angle), sin(angle), -sin(angle), cos(angle), 0, 0);
}

/** First the one, then the other. */
CGAffineTransform CGAffineTransformConcat(CGAffineTransform one, CGAffineTransform other) {
  return CGAffineTransformMake(one.a * other.a + one.b * other.c, one.a * other.b + one.b * other.d, one.c * other.a + one.d * other.c, one.c * other.b + one.d * other.d,
    one.tx * other.a + one.ty * other.c + other.tx, one.tx * other.b + one.ty * other.d + other.ty);
}

CGAffineTransform CGAffineTransformTranslate(CGAffineTransform transform, CGFloat tx, CGFloat ty) {
  return CGAffineTransformConcat(CGAffineTransformMakeTranslation(tx, ty), transform);
}

CGAffineTransform CGAffineTransformScale(CGAffineTransform transform, CGFloat sx, CGFloat sy) {
  return CGAffineTransformConcat(CGAffineTransformMakeScale(sx, sy), transform);
}

CGAffineTransform CGAffineTransformRotate(CGAffineTransform transform, CGFloat angle) {
  return CGAffineTransformConcat(CGAffineTransformMakeRotation(angle), transform);
}

CGAffineTransform CGAffineTransformInvert(CGAffineTransform t) {
  CGFloat determinant = t.a * t.d - t.b * t.c;
  if (determinant == 0) {
    return t;
  }
  return CGAffineTransformMake(t.d / determinant, -t.b / determinant, -t.c / determinant, t.a / determinant,
    (t.c * t.ty - t.d * t.tx) / determinant, (t.b * t.tx - t.a * t.ty) / determinant);
}

bool CGAffineTransformEqualToTransform(CGAffineTransform one, CGAffineTransform other) {
  return one.a == other.a && one.b == other.b && one.c == other.c && one.d == other.d && one.tx == other.tx && one.ty == other.ty;
}

bool CGAffineTransformIsIdentity(CGAffineTransform transform) {
  return CGAffineTransformEqualToTransform(transform, CGAffineTransformIdentity);
}

CGPoint CGPointApplyAffineTransform(CGPoint point, CGAffineTransform t) {
  return CGPointMake(t.a * point.x + t.c * point.y + t.tx, t.b * point.x + t.d * point.y + t.ty);
}

CGSize CGSizeApplyAffineTransform(CGSize size, CGAffineTransform t) {
  return CGSizeMake(t.a * size.width + t.c * size.height, t.b * size.width + t.d * size.height);
}

/** The smallest rectangle that holds the four corners. */
CGRect CGRectApplyAffineTransform(CGRect rect, CGAffineTransform transform) {
  if (CGRectIsNull(rect)) {
    return rect;
  }
  CGPoint one = CGPointApplyAffineTransform(rect.origin, transform);
  CGPoint other = CGPointApplyAffineTransform(CGPointMake(rect.origin.x + rect.size.width, rect.origin.y + rect.size.height), transform);
  CGPoint third = CGPointApplyAffineTransform(CGPointMake(rect.origin.x + rect.size.width, rect.origin.y), transform);
  CGPoint fourth = CGPointApplyAffineTransform(CGPointMake(rect.origin.x, rect.origin.y + rect.size.height), transform);
  return CGRectUnion(CGRectStandardize(CGRectMake(one.x, one.y, other.x - one.x, other.y - one.y)), CGRectStandardize(CGRectMake(third.x, third.y, fourth.x - third.x, fourth.y - third.y)));
}

#pragma mark - Color spaces

struct CGColorSpace {
  CFRuntimeBase base;
  CFStringRef name;
  CGColorSpaceModel model;
  bool extended; // with components below 0 and above 1
};

static CFStringRef describeSpace(CFTypeRef object) {
  return CFStringCreateWithFormat(NULL, NULL, CFSTR("<CGColorSpace %p> (%@)"), object, ((CGColorSpaceRef) object)->name);
}

DEFINE_TYPE(CGColorSpaceGetTypeID, "CGColorSpace", .copyDebugDescription = describeSpace)

const CFStringRef kCGColorSpaceGenericGray = CFSTR("kCGColorSpaceGenericGray");
const CFStringRef kCGColorSpaceGenericRGB = CFSTR("kCGColorSpaceGenericRGB");
const CFStringRef kCGColorSpaceGenericGrayGamma2_2 = CFSTR("kCGColorSpaceGenericGrayGamma2_2");
const CFStringRef kCGColorSpaceExtendedGray = CFSTR("kCGColorSpaceExtendedGray");
const CFStringRef kCGColorSpaceSRGB = CFSTR("kCGColorSpaceSRGB");
const CFStringRef kCGColorSpaceExtendedSRGB = CFSTR("kCGColorSpaceExtendedSRGB");
const CFStringRef kCGColorSpaceDisplayP3 = CFSTR("kCGColorSpaceDisplayP3");

/** There is one object for each space, however often it is created. */
static CGColorSpaceRef getSpace(CFStringRef name) {
  static CFDictionaryRef spaces;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    const struct {
      CFStringRef name;
      CGColorSpaceModel model;
      bool extended;
    } known[] = {
      {CFSTR("kCGColorSpaceDeviceGray"), kCGColorSpaceModelMonochrome}, {CFSTR("kCGColorSpaceDeviceRGB"), kCGColorSpaceModelRGB},
      {kCGColorSpaceGenericGray, kCGColorSpaceModelMonochrome}, {kCGColorSpaceGenericRGB, kCGColorSpaceModelRGB},
      {kCGColorSpaceGenericGrayGamma2_2, kCGColorSpaceModelMonochrome}, {kCGColorSpaceExtendedGray, kCGColorSpaceModelMonochrome, true},
      {kCGColorSpaceSRGB, kCGColorSpaceModelRGB}, {kCGColorSpaceExtendedSRGB, kCGColorSpaceModelRGB, true}, {kCGColorSpaceDisplayP3, kCGColorSpaceModelRGB}
    };
    CFMutableDictionaryRef all = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    for (int i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
      CGColorSpaceRef space = createObject(NULL, CGColorSpaceGetTypeID(), sizeof(struct CGColorSpace));
      space->name = known[i].name;
      space->model = known[i].model;
      space->extended = known[i].extended;
      CFDictionarySetValue(all, space->name, space);
      CFRelease(space);
    }
    spaces = all;
  });
  return (CGColorSpaceRef) CFDictionaryGetValue(spaces, name);
}

CGColorSpaceRef CGColorSpaceCreateDeviceRGB() {
  return CGColorSpaceRetain(getSpace(CFSTR("kCGColorSpaceDeviceRGB")));
}

CGColorSpaceRef CGColorSpaceCreateDeviceGray() {
  return CGColorSpaceRetain(getSpace(CFSTR("kCGColorSpaceDeviceGray")));
}

CGColorSpaceRef CGColorSpaceCreateWithName(CFStringRef name) {
  return CGColorSpaceRetain(getSpace(name));
}

CFStringRef CGColorSpaceCopyName(CGColorSpaceRef space) {
  return CFRetain(space->name);
}

CFStringRef CGColorSpaceGetName(CGColorSpaceRef space) {
  return space->name;
}

CGColorSpaceModel CGColorSpaceGetModel(CGColorSpaceRef space) {
  return space ? space->model : kCGColorSpaceModelUnknown;
}

size_t CGColorSpaceGetNumberOfComponents(CGColorSpaceRef space) {
  return space ? space->model == kCGColorSpaceModelRGB ? 3 : 1 : 0;
}

CGColorSpaceRef CGColorSpaceRetain(CGColorSpaceRef space) {
  return space ? (CGColorSpaceRef) CFRetain(space) : NULL;
}

void CGColorSpaceRelease(CGColorSpaceRef space) {
  if (space) {
    CFRelease(space);
  }
}

#pragma mark - Colors

struct CGColor {
  CFRuntimeBase base;
  CGColorSpaceRef space;
  CGFloat components[4]; // the last one is alpha
};

static void finalizeColor(CFTypeRef object) {
  CGColorSpaceRelease(((CGColorRef) object)->space);
}

static Boolean equalColors(CFTypeRef one, CFTypeRef other) {
  CGColorRef color = (CGColorRef) one, second = (CGColorRef) other;
  return color->space == second->space && memcmp(color->components, second->components, CGColorGetNumberOfComponents(color) * sizeof(CGFloat)) == 0;
}

static CFHashCode hashColor(CFTypeRef object) {
  CGColorRef color = (CGColorRef) object;
  CFHashCode hash = 0;
  for (size_t i = 0; i < CGColorGetNumberOfComponents(color); i++) {
    hash = hash * 31 + (CFHashCode) (color->components[i] * 255);
  }
  return hash;
}

static CFStringRef describeColor(CFTypeRef object) {
  CGColorRef color = (CGColorRef) object;
  CFMutableStringRef text = CFStringCreateMutable(NULL, 0);
  CFStringAppendFormat(text, NULL, CFSTR("<CGColor %p> [%@] ("), color, color->space);
  for (size_t i = 0; i < CGColorGetNumberOfComponents(color); i++) {
    CFStringAppendFormat(text, NULL, CFSTR(" %g"), color->components[i]);
  }
  CFStringAppend(text, CFSTR(" )"));
  return text;
}

DEFINE_TYPE(CGColorGetTypeID, "CGColor", .finalize = finalizeColor, .equal = equalColors, .hash = hashColor, .copyDebugDescription = describeColor)

static CGFloat clamp(CGFloat value) {
  return fmin(fmax(value, 0), 1);
}

CGColorRef CGColorCreate(CGColorSpaceRef space, const CGFloat *components) {
  if (!space || !components) {
    return NULL;
  }
  CGColorRef color = createObject(NULL, CGColorGetTypeID(), sizeof(struct CGColor));
  color->space = CGColorSpaceRetain(space);
  size_t count = CGColorSpaceGetNumberOfComponents(space);
  for (size_t i = 0; i <= count; i++) {
    color->components[i] = space->extended && i < count ? components[i] : clamp(components[i]);
  }
  return color;
}

CGColorRef CGColorCreateCopy(CGColorRef color) {
  return CGColorRetain(color);
}

CGColorRef CGColorCreateCopyWithAlpha(CGColorRef color, CGFloat alpha) {
  if (!color) {
    return NULL;
  }
  CGFloat components[4];
  memcpy(components, color->components, sizeof(components));
  components[CGColorSpaceGetNumberOfComponents(color->space)] = alpha;
  return CGColorCreate(color->space, components);
}

bool CGColorEqualToColor(CGColorRef one, CGColorRef other) {
  return one == other || one && other && CFEqual(one, other);
}

size_t CGColorGetNumberOfComponents(CGColorRef color) {
  return color ? CGColorSpaceGetNumberOfComponents(color->space) + 1 : 0;
}

const CGFloat *CGColorGetComponents(CGColorRef color) {
  return color ? color->components : NULL;
}

CGFloat CGColorGetAlpha(CGColorRef color) {
  return color ? color->components[CGColorSpaceGetNumberOfComponents(color->space)] : 0;
}

CGColorSpaceRef CGColorGetColorSpace(CGColorRef color) {
  return color ? color->space : NULL;
}

CGColorRef CGColorRetain(CGColorRef color) {
  return color ? (CGColorRef) CFRetain(color) : NULL;
}

void CGColorRelease(CGColorRef color) {
  if (color) {
    CFRelease(color);
  }
}

#pragma mark - Data providers

struct CGDataProvider {
  CFRuntimeBase base;
  CFDataRef data; // or what follows
  void *info;
  const void *bytes;
  size_t size;
  CGDataProviderReleaseDataCallback release;
};

static void finalizeProvider(CFTypeRef object) {
  CGDataProviderRef provider = (CGDataProviderRef) object;
  if (provider->data) {
    CFRelease(provider->data);
  }
  if (provider->release) {
    provider->release(provider->info, provider->bytes, provider->size);
  }
}

DEFINE_TYPE(CGDataProviderGetTypeID, "CGDataProvider", .finalize = finalizeProvider)

CGDataProviderRef CGDataProviderCreateWithData(void *info, const void *data, size_t size, CGDataProviderReleaseDataCallback release) {
  CGDataProviderRef provider = createObject(NULL, CGDataProviderGetTypeID(), sizeof(struct CGDataProvider));
  provider->info = info;
  provider->bytes = data;
  provider->size = size;
  provider->release = release;
  TRACE("data=%p, size=%zu, provider=%p", data, size, provider);
  return provider;
}

CGDataProviderRef CGDataProviderCreateWithCFData(CFDataRef data) {
  if (!data) {
    return NULL;
  }
  CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, CFDataGetBytePtr(data), CFDataGetLength(data), NULL);
  provider->data = CFRetain(data);
  return provider;
}

static void freeFile(void *info, const void *data, size_t size) {
  free((void *) data);
}

CGDataProviderRef CGDataProviderCreateWithFilename(const char *filename) {
  FILE *file = fopen(filename, "r");
  if (!file) {
    PRINT_CALL("filename=%s, err=%s", filename, strerror(errno));
    return NULL;
  }
  fseek(file, 0, SEEK_END);
  long size = ftell(file);
  rewind(file);
  void *data = malloc(size);
  size_t read = fread(data, 1, size, file);
  fclose(file);
  TRACE("filename=%s, size=%ld, read=%zu", filename, size, read);
  return CGDataProviderCreateWithData(NULL, data, read, freeFile);
}

CGDataProviderRef CGDataProviderCreateWithURL(CFURLRef url) {
  UInt8 path[PATH_MAX];
  return CFURLGetFileSystemRepresentation(url, true, path, sizeof(path)) ? CGDataProviderCreateWithFilename((char *) path) : NULL;
}

CFDataRef CGDataProviderCopyData(CGDataProviderRef provider) {
  return provider ? CFDataCreate(NULL, provider->bytes, provider->size) : NULL;
}

CGDataProviderRef CGDataProviderRetain(CGDataProviderRef provider) {
  return provider ? (CGDataProviderRef) CFRetain(provider) : NULL;
}

void CGDataProviderRelease(CGDataProviderRef provider) {
  TRACE("provider=%p", provider);
  if (provider) {
    CFRelease(provider);
  }
}

#pragma mark - Pixels

/** Where the components of a pixel are, of those with 8 bits each. There are none of what is -1. */
typedef struct {
  int size;
  int red, green, blue; // all the same one for a gray pixel
  int alpha;
  int unused;
  bool premultiplied;
} Format;

static bool getFormat(CGColorSpaceRef space, size_t bitsPerComponent, size_t bitsPerPixel, CGBitmapInfo info, Format *format) {
  CGImageAlphaInfo alpha = info & kCGBitmapAlphaInfoMask;
  CGBitmapInfo order = info & kCGBitmapByteOrderMask;
  bool rgb = CGColorSpaceGetModel(space) == kCGColorSpaceModelRGB;
  *format = (Format) {(int) bitsPerPixel / 8, -1, -1, -1, -1, -1, alpha == kCGImageAlphaPremultipliedLast || alpha == kCGImageAlphaPremultipliedFirst};
  if (bitsPerComponent != 8 || info & kCGBitmapFloatComponents) {
    return false;
  }
  if (bitsPerPixel == 8 && alpha == kCGImageAlphaOnly) {
    format->alpha = 0;
    return true;
  }
  if (!rgb) {
    format->red = format->green = format->blue = 0;
    if (bitsPerPixel == 16) {
      *(alpha == kCGImageAlphaNoneSkipLast ? &format->unused : &format->alpha) = 1;
      return alpha == kCGImageAlphaLast || alpha == kCGImageAlphaPremultipliedLast || alpha == kCGImageAlphaNoneSkipLast;
    }
    return bitsPerPixel == 8 && alpha == kCGImageAlphaNone;
  }
  if (bitsPerPixel == 24 && alpha == kCGImageAlphaNone) {
    format->red = 0;
    format->green = 1;
    format->blue = 2;
    return true;
  }
  if (bitsPerPixel != 32 || order != kCGBitmapByteOrderDefault && order != kCGBitmapByteOrder32Big && order != kCGBitmapByteOrder32Little) {
    return false;
  }
  bool first = alpha == kCGImageAlphaPremultipliedFirst || alpha == kCGImageAlphaFirst || alpha == kCGImageAlphaNoneSkipFirst;
  int reversed = order == kCGBitmapByteOrder32Little ? 3 : 0;
  format->red = (first ? 1 : 0) ^ reversed;
  format->green = (first ? 2 : 1) ^ reversed;
  format->blue = (first ? 3 : 2) ^ reversed;
  *(alpha == kCGImageAlphaNone || alpha == kCGImageAlphaNoneSkipLast || alpha == kCGImageAlphaNoneSkipFirst ? &format->unused : &format->alpha) = (first ? 0 : 3) ^ reversed;
  return true;
}

static CGFloat toLinear(CGFloat value) {
  return value <= 0.04045 ? value / 12.92 : pow((value + 0.055) / 1.055, 2.4);
}

/** The brightness of a color of sRGB. */
static CGFloat toGray(CGFloat red, CGFloat green, CGFloat blue) {
  if (red == green && green == blue) {
    return red;
  }
  CGFloat linear = 0.2225045 * toLinear(red) + 0.7168786 * toLinear(green) + 0.0606169 * toLinear(blue);
  return linear <= 0.0031308 ? linear * 12.92 : 1.055 * pow(linear, 1 / 2.4) - 0.055;
}

typedef struct {
  uint8_t red, green, blue, alpha; // premultiplied
} Pixel;

static uint8_t toByte(CGFloat value) {
  return (uint8_t) lround(clamp(value) * 255);
}

/** The color as a bitmap of that space has it. */
static Pixel toPixel(CGFloat red, CGFloat green, CGFloat blue, CGFloat alpha, bool gray) {
  if (gray) {
    red = green = blue = toGray(red, green, blue);
  }
  return (Pixel) {toByte(red * alpha), toByte(green * alpha), toByte(blue * alpha), toByte(alpha)};
}

static Pixel readPixel(const uint8_t *from, const Format *format, bool gray) {
  CGFloat alpha = format->alpha < 0 ? 1 : from[format->alpha] / 255.0;
  if (format->red < 0 || alpha == 0) {
    return (Pixel) {0, 0, 0, toByte(alpha)};
  }
  CGFloat scale = format->premultiplied ? 255 * alpha : 255;
  return toPixel(from[format->red] / scale, from[format->green] / scale, from[format->blue] / scale, alpha, gray);
}

#pragma mark - Images

struct CGImage {
  CFRuntimeBase base;
  size_t width, height, bitsPerComponent, bitsPerPixel, bytesPerRow;
  CGColorSpaceRef space;
  CGBitmapInfo info;
  CGDataProviderRef provider;
  bool interpolate;
  CGColorRenderingIntent intent;
};

static void finalizeImage(CFTypeRef object) {
  CGImageRef image = (CGImageRef) object;
  CGColorSpaceRelease(image->space);
  CGDataProviderRelease(image->provider);
}

static CFStringRef describeImage(CFTypeRef object) {
  CGImageRef image = (CGImageRef) object;
  return CFStringCreateWithFormat(NULL, NULL, CFSTR("<CGImage %p>\n\t<%@>\n\t\twidth = %zu, height = %zu, bpc = %zu, bpp = %zu, row bytes = %zu"),
    image, image->space, image->width, image->height, image->bitsPerComponent, image->bitsPerPixel, image->bytesPerRow);
}

DEFINE_TYPE(CGImageGetTypeID, "CGImage", .finalize = finalizeImage, .copyDebugDescription = describeImage)

CGImageRef CGImageCreate(size_t width, size_t height, size_t bitsPerComponent, size_t bitsPerPixel, size_t bytesPerRow, CGColorSpaceRef space, CGBitmapInfo info,
    CGDataProviderRef provider, const CGFloat *decode, bool interpolate, CGColorRenderingIntent intent) {
  if (!width || !height || !provider || bytesPerRow * 8 < width * bitsPerPixel) {
    return NULL;
  }
  if (decode) {
    PRINT_CALL("a decode array is not supported");
  }
  CGImageRef image = createObject(NULL, CGImageGetTypeID(), sizeof(struct CGImage));
  image->width = width;
  image->height = height;
  image->bitsPerComponent = bitsPerComponent;
  image->bitsPerPixel = bitsPerPixel;
  image->bytesPerRow = bytesPerRow;
  image->space = CGColorSpaceRetain(space);
  image->info = info;
  image->provider = CGDataProviderRetain(provider);
  image->interpolate = interpolate;
  image->intent = intent;
  return image;
}

/** Takes the pixels, which were allocated. */
static CGImageRef createImage(size_t width, size_t height, size_t bytesPerPixel, size_t bytesPerRow, CGColorSpaceRef space, CGBitmapInfo info, void *pixels, bool interpolate, CGColorRenderingIntent intent) {
  CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, pixels, bytesPerRow * height, freeFile);
  CGImageRef image = CGImageCreate(width, height, 8, bytesPerPixel * 8, bytesPerRow, space, info, provider, NULL, interpolate, intent);
  CGDataProviderRelease(provider);
  return image;
}

/** Of the colors of a palette and components of 16 bits it makes RGB with 8 bits. */
CGImageRef CGImageCreateWithPNGDataProvider(CGDataProviderRef source, const CGFloat *decode, bool interpolate, CGColorRenderingIntent intent) {
  if (!source) {
    return NULL;
  }
  spng_ctx *png = spng_ctx_new(0);
  struct spng_ihdr header;
  struct spng_trns transparent;
  uint8_t *pixels = NULL;
  size_t size = 0;
  int error = spng_set_png_buffer(png, source->bytes, source->size);
  if (!error && !(error = spng_get_ihdr(png, &header)) && !(error = spng_decoded_image_size(png, SPNG_FMT_RGBA8, &size))) {
    pixels = malloc(size);
    error = spng_decode_image(png, pixels, size, SPNG_FMT_RGBA8, SPNG_DECODE_TRNS);
  }
  bool alpha = !error && (header.color_type & 4 || spng_get_trns(png, &transparent) == 0);
  spng_ctx_free(png);
  if (error) {
    PRINT_CALL("source=%p, error=%s", source, spng_strerror(error));
    free(pixels);
    return NULL;
  }
  TRACE("source=%p, width=%u, height=%u, type=%d", source, header.width, header.height, header.color_type);
  bool gray = header.color_type == SPNG_COLOR_TYPE_GRAYSCALE || header.color_type == SPNG_COLOR_TYPE_GRAYSCALE_ALPHA;
  size_t bytes = gray ? alpha ? 2 : 1 : 4;
  if (gray) {
    for (size_t i = 0; i < size / 4; i++) {
      pixels[i * bytes] = pixels[i * 4];
      if (alpha) {
        pixels[i * bytes + 1] = pixels[i * 4 + 3];
      }
    }
  }
  CGBitmapInfo info = alpha ? kCGImageAlphaLast : gray ? kCGImageAlphaNone : kCGImageAlphaNoneSkipLast;
  return createImage(header.width, header.height, bytes, header.width * bytes, getSpace(gray ? kCGColorSpaceGenericGrayGamma2_2 : kCGColorSpaceSRGB), info, pixels, interpolate, intent);
}

CGImageRef CGImageCreateWithImageInRect(CGImageRef image, CGRect rect) {
  if (!image) {
    return NULL;
  }
  rect = CGRectIntersection(CGRectIntegral(rect), CGRectMake(0, 0, image->width, image->height));
  if (CGRectIsEmpty(rect)) {
    return NULL;
  }
  size_t bytes = image->bitsPerPixel / 8, row = (size_t) rect.size.width * bytes, height = (size_t) rect.size.height;
  uint8_t *pixels = malloc(row * height);
  for (size_t y = 0; y < height; y++) {
    memcpy(pixels + y * row, (uint8_t *) image->provider->bytes + ((size_t) rect.origin.y + y) * image->bytesPerRow + (size_t) rect.origin.x * bytes, row);
  }
  CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, pixels, row * height, freeFile);
  CGImageRef part = CGImageCreate((size_t) rect.size.width, height, image->bitsPerComponent, image->bitsPerPixel, row, image->space, image->info, provider, NULL, image->interpolate, image->intent);
  CGDataProviderRelease(provider);
  return part;
}

CGImageRef CGImageCreateCopy(CGImageRef image) {
  return CGImageRetain(image);
}

size_t CGImageGetWidth(CGImageRef image) {
  TRACE("image=%p, width=%zu", image, image ? image->width : 0);
  return image ? image->width : 0;
}

size_t CGImageGetHeight(CGImageRef image) {
  TRACE("image=%p, height=%zu", image, image ? image->height : 0);
  return image ? image->height : 0;
}

size_t CGImageGetBitsPerComponent(CGImageRef image) {
  return image ? image->bitsPerComponent : 0;
}

size_t CGImageGetBitsPerPixel(CGImageRef image) {
  return image ? image->bitsPerPixel : 0;
}

size_t CGImageGetBytesPerRow(CGImageRef image) {
  return image ? image->bytesPerRow : 0;
}

CGColorSpaceRef CGImageGetColorSpace(CGImageRef image) {
  return image ? image->space : NULL;
}

CGImageAlphaInfo CGImageGetAlphaInfo(CGImageRef image) {
  return CGImageGetBitmapInfo(image) & kCGBitmapAlphaInfoMask;
}

CGBitmapInfo CGImageGetBitmapInfo(CGImageRef image) {
  return image ? image->info : 0;
}

CGDataProviderRef CGImageGetDataProvider(CGImageRef image) {
  return image ? image->provider : NULL;
}

bool CGImageGetShouldInterpolate(CGImageRef image) {
  return image && image->interpolate;
}

CGColorRenderingIntent CGImageGetRenderingIntent(CGImageRef image) {
  return image ? image->intent : kCGRenderingIntentDefault;
}

bool CGImageIsMask(CGImageRef image) {
  return false;
}

CGImageRef CGImageRetain(CGImageRef image) {
  return image ? (CGImageRef) CFRetain(image) : NULL;
}

void CGImageRelease(CGImageRef image) {
  if (image) {
    CFRelease(image);
  }
}

#pragma mark - Bitmap contexts

typedef struct State {
  CGAffineTransform transform;
  CGFloat red, green, blue, alpha; // of the color to fill with
  CGFloat globalAlpha;
  CGBlendMode mode;
  CGInterpolationQuality quality;
  bool smooth;
  CGRect clip; // in the bitmap
  struct State *saved;
} State;

struct CGContext {
  CFRuntimeBase base;
  uint8_t *data;
  CGBitmapContextReleaseDataCallback release;
  void *releaseInfo;
  size_t width, height, bitsPerPixel, bytesPerRow;
  CGColorSpaceRef space;
  CGBitmapInfo info;
  Format format;
  State *state;
};

static void popState(CGContextRef context) {
  State *state = context->state;
  context->state = state->saved;
  free(state);
}

static void finalizeContext(CFTypeRef object) {
  CGContextRef context = (CGContextRef) object;
  while (context->state) {
    popState(context);
  }
  if (context->release) {
    context->release(context->releaseInfo, context->data);
  }
  CGColorSpaceRelease(context->space);
}

DEFINE_TYPE(CGContextGetTypeID, "CGContext", .finalize = finalizeContext)

static void freeBitmap(void *info, void *data) {
  free(data);
}

CGContextRef CGBitmapContextCreateWithData(void *data, size_t width, size_t height, size_t bitsPerComponent, size_t bytesPerRow, CGColorSpaceRef space, uint32_t info,
    CGBitmapContextReleaseDataCallback release, void *releaseInfo) {
  CGImageAlphaInfo alpha = info & kCGBitmapAlphaInfoMask;
  bool rgb = CGColorSpaceGetModel(space) == kCGColorSpaceModelRGB;
  size_t bitsPerPixel = (rgb ? 4 : alpha == kCGImageAlphaNone || alpha == kCGImageAlphaOnly ? 1 : 2) * bitsPerComponent;
  bool straight = alpha == kCGImageAlphaLast || alpha == kCGImageAlphaFirst;
  if (!width || !height || straight || rgb && (alpha == kCGImageAlphaNone || alpha == kCGImageAlphaOnly) || !space && alpha != kCGImageAlphaOnly
      || bytesPerRow && bytesPerRow * 8 < width * bitsPerPixel) {
    TRACE("refused: width=%zu, height=%zu, bitsPerComponent=%zu, bytesPerRow=%zu, space=%p, info=0x%x", width, height, bitsPerComponent, bytesPerRow, space, info);
    return NULL; // as a device does
  }
  Format format;
  if (!getFormat(space, bitsPerComponent, bitsPerPixel, info, &format)) {
    PRINT_CALL("unsupported: width=%zu, height=%zu, bitsPerComponent=%zu, bytesPerRow=%zu, space=%p, info=0x%x", width, height, bitsPerComponent, bytesPerRow, space, info);
    return NULL;
  }
  CGContextRef context = createObject(NULL, CGContextGetTypeID(), sizeof(struct CGContext));
  context->bytesPerRow = bytesPerRow ? bytesPerRow : (width * bitsPerPixel / 8 + 31) & ~31;
  context->data = data ? data : calloc(height, context->bytesPerRow);
  context->release = data ? release : freeBitmap;
  context->releaseInfo = releaseInfo;
  context->width = width;
  context->height = height;
  context->bitsPerPixel = bitsPerPixel;
  context->space = CGColorSpaceRetain(space);
  context->info = info;
  context->format = format;
  context->state = calloc(1, sizeof(State));
  context->state->transform = CGAffineTransformIdentity;
  context->state->alpha = context->state->globalAlpha = 1;
  context->state->smooth = true;
  context->state->clip = CGRectMake(0, 0, width, height);
  TRACE("data=%p, width=%zu, height=%zu, bitsPerComponent=%zu, bytesPerRow=%zu, space=%p, info=0x%x, context=%p", data, width, height, bitsPerComponent, bytesPerRow, space, info, context);
  return context;
}

CGContextRef CGBitmapContextCreate(void *data, size_t width, size_t height, size_t bitsPerComponent, size_t bytesPerRow, CGColorSpaceRef space, uint32_t info) {
  return CGBitmapContextCreateWithData(data, width, height, bitsPerComponent, bytesPerRow, space, info, NULL, NULL);
}

void *CGBitmapContextGetData(CGContextRef context) {
  TRACE("context=%p, data=%p", context, context ? context->data : NULL);
  return context ? context->data : NULL;
}

size_t CGBitmapContextGetWidth(CGContextRef context) {
  return context ? context->width : 0;
}

size_t CGBitmapContextGetHeight(CGContextRef context) {
  return context ? context->height : 0;
}

size_t CGBitmapContextGetBitsPerComponent(CGContextRef context) {
  return context ? 8 : 0;
}

size_t CGBitmapContextGetBitsPerPixel(CGContextRef context) {
  return context ? context->bitsPerPixel : 0;
}

size_t CGBitmapContextGetBytesPerRow(CGContextRef context) {
  return context ? context->bytesPerRow : 0;
}

CGColorSpaceRef CGBitmapContextGetColorSpace(CGContextRef context) {
  return context ? context->space : NULL;
}

CGBitmapInfo CGBitmapContextGetBitmapInfo(CGContextRef context) {
  return context ? context->info : 0;
}

CGImageAlphaInfo CGBitmapContextGetAlphaInfo(CGContextRef context) {
  return CGBitmapContextGetBitmapInfo(context) & kCGBitmapAlphaInfoMask;
}

CGImageRef CGBitmapContextCreateImage(CGContextRef context) {
  if (!context) {
    return NULL;
  }
  size_t size = context->bytesPerRow * context->height;
  return createImage(context->width, context->height, context->bitsPerPixel / 8, context->bytesPerRow, context->space, context->info, memcpy(malloc(size), context->data, size), true, kCGRenderingIntentDefault);
}

CGContextRef CGContextRetain(CGContextRef context) {
  return context ? (CGContextRef) CFRetain(context) : NULL;
}

void CGContextRelease(CGContextRef context) {
  TRACE("context=%p", context);
  if (context) {
    CFRelease(context);
  }
}

void CGContextSaveGState(CGContextRef context) {
  if (!context) {
    return;
  }
  State *state = malloc(sizeof(State));
  *state = *context->state;
  state->saved = context->state;
  context->state = state;
}

void CGContextRestoreGState(CGContextRef context) {
  if (context && context->state->saved) {
    popState(context);
  }
}

CGAffineTransform CGContextGetCTM(CGContextRef context) {
  return context ? context->state->transform : CGAffineTransformIdentity;
}

void CGContextConcatCTM(CGContextRef context, CGAffineTransform transform) {
  if (!context) {
    return;
  }
  context->state->transform = CGAffineTransformConcat(transform, context->state->transform);
}

void CGContextTranslateCTM(CGContextRef context, CGFloat tx, CGFloat ty) {
  CGContextConcatCTM(context, CGAffineTransformMakeTranslation(tx, ty));
}

void CGContextScaleCTM(CGContextRef context, CGFloat sx, CGFloat sy) {
  CGContextConcatCTM(context, CGAffineTransformMakeScale(sx, sy));
}

void CGContextRotateCTM(CGContextRef context, CGFloat angle) {
  CGContextConcatCTM(context, CGAffineTransformMakeRotation(angle));
}

void CGContextSetInterpolationQuality(CGContextRef context, CGInterpolationQuality quality) {
  if (!context) {
    return;
  }
  context->state->quality = quality;
}

void CGContextSetShouldAntialias(CGContextRef context, bool smooth) {
  if (context) {
    context->state->smooth = smooth;
  }
}

CGInterpolationQuality CGContextGetInterpolationQuality(CGContextRef context) {
  return context ? context->state->quality : kCGInterpolationDefault;
}

void CGContextSetAlpha(CGContextRef context, CGFloat alpha) {
  if (!context) {
    return;
  }
  context->state->globalAlpha = clamp(alpha);
}

void CGContextSetBlendMode(CGContextRef context, CGBlendMode mode) {
  if (!context) {
    return;
  }
  if (mode != kCGBlendModeNormal && mode != kCGBlendModeCopy) {
    PRINT_CALL("unsupported: mode=%d", mode);
  }
  context->state->mode = mode;
}

void CGContextSetRGBFillColor(CGContextRef context, CGFloat red, CGFloat green, CGFloat blue, CGFloat alpha) {
  if (!context) {
    return;
  }
  context->state->red = red;
  context->state->green = green;
  context->state->blue = blue;
  context->state->alpha = alpha;
}

void CGContextSetGrayFillColor(CGContextRef context, CGFloat gray, CGFloat alpha) {
  CGContextSetRGBFillColor(context, gray, gray, gray, alpha);
}

void CGContextSetFillColorWithColor(CGContextRef context, CGColorRef color) {
  static const CGFloat black[] = {0, 1};
  const CGFloat *components = color ? color->components : black;
  if (color && CGColorSpaceGetModel(color->space) == kCGColorSpaceModelRGB) {
    CGContextSetRGBFillColor(context, components[0], components[1], components[2], components[3]);
  } else {
    CGContextSetGrayFillColor(context, components[0], components[1]);
  }
}

/** From the space of the user, whose y grows upwards, to that of the bitmap, whose first row is on top. */
static CGAffineTransform toBitmap(CGContextRef context) {
  return CGAffineTransformConcat(context->state->transform, CGAffineTransformMake(1, 0, 0, -1, 0, context->height));
}

static bool isGray(CGContextRef context) {
  return CGColorSpaceGetModel(context->space) == kCGColorSpaceModelMonochrome;
}

/** Whether the sides of a rectangle are not along those of the bitmap. */
static bool isTurned(CGAffineTransform transform) {
  return fabs(transform.b) + fabs(transform.c) > 1e-9 && fabs(transform.a) + fabs(transform.d) > 1e-9;
}

/** How far the point is inside of one of the four sides of the pixel, negative when it is outside. */
static CGFloat getInside(CGPoint point, int side, size_t x, size_t y) {
  switch (side) {
    case 0: return point.x - x;
    case 1: return x + 1 - point.x;
    case 2: return point.y - y;
    default: return y + 1 - point.y;
  }
}

/** The area that a rectangle has in a pixel, when it is turned: what is left of it once it is cut along the four sides of the pixel. */
static CGFloat getTurnedArea(const CGPoint corners[4], size_t x, size_t y) {
  CGPoint points[8], cut[8];
  int count = 4;
  memcpy(points, corners, 4 * sizeof(CGPoint));
  for (int side = 0; side < 4; side++) {
    int left = 0;
    for (int i = 0; i < count; i++) {
      CGPoint from = points[i], to = points[(i + 1) % count];
      CGFloat start = getInside(from, side, x, y), end = getInside(to, side, x, y);
      if (start >= 0) {
        cut[left++] = from;
      }
      if (start > 0 && end < 0 || start < 0 && end > 0) {
        CGFloat part = start / (start - end);
        cut[left++] = CGPointMake(from.x + (to.x - from.x) * part, from.y + (to.y - from.y) * part);
      }
    }
    memcpy(points, cut, sizeof(points));
    count = left;
  }
  CGFloat area = 0;
  for (int i = 0; i < count; i++) {
    CGPoint from = points[i], to = points[(i + 1) % count];
    area += (from.x - x) * (to.y - y) - (to.x - x) * (from.y - y);
  }
  return fabs(area) / 2;
}

static CGFloat getOverlap(CGFloat min, CGFloat max, size_t at) {
  return fmin(max, at + 1) - fmax(min, at);
}

static CGFloat getArea(CGRect rect, size_t x, size_t y) {
  return getOverlap(rect.origin.x, rect.origin.x + rect.size.width, x) * getOverlap(rect.origin.y, rect.origin.y + rect.size.height, y);
}

/** Calls the block for the pixels that have a part in the rectangle of the user, with the size of that part: 255 for all of a pixel. */
static void forPixels(CGContextRef context, CGRect rect, void (^block)(size_t x, size_t y, uint8_t *pixel, int coverage)) {
  CGAffineTransform transform = toBitmap(context);
  CGRect bounds = CGRectApplyAffineTransform(rect, transform), clip = context->state->clip, area = CGRectIntersection(bounds, clip);
  if (CGRectIsEmpty(area)) {
    return;
  }
  CGFloat minX = CGRectGetMinX(rect), minY = CGRectGetMinY(rect), maxX = CGRectGetMaxX(rect), maxY = CGRectGetMaxY(rect);
  CGPoint corners[] = {CGPointMake(minX, minY), CGPointMake(maxX, minY), CGPointMake(maxX, maxY), CGPointMake(minX, maxY)};
  for (int i = 0; i < 4; i++) {
    corners[i] = CGPointApplyAffineTransform(corners[i], transform);
  }
  const CGPoint *turned = isTurned(transform) ? corners : NULL;
  for (size_t y = (size_t) area.origin.y; y < CGRectGetMaxY(area); y++) {
    for (size_t x = (size_t) area.origin.x; x < CGRectGetMaxX(area); x++) {
      CGFloat part = turned ? getTurnedArea(turned, x, y) : getArea(bounds, x, y), clipped = getArea(clip, x, y);
      int coverage = context->state->smooth ? (int) (part * 255 + (turned ? 0.5 : 0)) * (int) (clipped * 255) / 255 : part > 0 && clipped > 0 ? 255 : 0;
      if (coverage) {
        block(x, y, context->data + y * context->bytesPerRow + x * context->format.size, coverage);
      }
    }
  }
}

static uint8_t over(uint8_t from, uint8_t below, uint8_t alpha) {
  return (uint8_t) (from + lround(below * (255 - alpha) / 255.0));
}

/** @param from the color, as far as it covers the pixel */
static void blend(CGContextRef context, uint8_t *to, Pixel from, int coverage) {
  const Format *format = &context->format;
  if (context->state->globalAlpha != 1) {
    CGFloat alpha = context->state->globalAlpha;
    from = (Pixel) {(uint8_t) lround(from.red * alpha), (uint8_t) lround(from.green * alpha), (uint8_t) lround(from.blue * alpha), (uint8_t) lround(from.alpha * alpha)};
  }
  uint8_t alpha = context->state->mode == kCGBlendModeCopy ? (uint8_t) coverage : from.alpha;
  if (format->red >= 0) {
    to[format->red] = over(from.red, to[format->red], alpha);
  }
  if (format->green != format->red) {
    to[format->green] = over(from.green, to[format->green], alpha);
    to[format->blue] = over(from.blue, to[format->blue], alpha);
  }
  if (format->alpha >= 0) {
    to[format->alpha] = over(from.alpha, to[format->alpha], alpha);
  }
  if (format->unused >= 0) {
    to[format->unused] = 255;
  }
}

void CGContextClipToRect(CGContextRef context, CGRect rect) {
  if (!context) {
    return;
  }
  CGAffineTransform transform = toBitmap(context);
  if (isTurned(transform)) {
    PRINT_CALL("unsupported: a rectangle that is turned, instead of which the one around it is taken");
  }
  context->state->clip = CGRectIntersection(CGRectApplyAffineTransform(rect, transform), context->state->clip);
}

void CGContextClearRect(CGContextRef context, CGRect rect) {
  if (!context) {
    return;
  }
  forPixels(context, rect, ^(size_t x, size_t y, uint8_t *pixel, int coverage) {
    for (int i = 0; i < context->format.size; i++) {
      pixel[i] = over(0, pixel[i], (uint8_t) coverage);
    }
  });
}

void CGContextFillRect(CGContextRef context, CGRect rect) {
  if (!context) {
    return;
  }
  const State *state = context->state;
  Pixel color = toPixel(state->red, state->green, state->blue, state->alpha, isGray(context));
  forPixels(context, rect, ^(size_t x, size_t y, uint8_t *pixel, int coverage) {
    blend(context, pixel, coverage == 255 ? color : toPixel(state->red, state->green, state->blue, state->alpha * coverage / 255, isGray(context)), coverage);
  });
}

/** The mean of the pixels in the part of the image, each one weighted with how much of it is in there. */
static Pixel average(const Pixel *pixels, CGImageRef image, CGFloat minX, CGFloat minY, CGFloat maxX, CGFloat maxY) {
  CGFloat red = 0, green = 0, blue = 0, alpha = 0, sum = 0;
  minX = fmax(minX, 0);
  minY = fmax(minY, 0);
  maxX = fmin(maxX, image->width);
  maxY = fmin(maxY, image->height);
  for (size_t y = (size_t) minY; y < maxY; y++) {
    CGFloat height = fmin(y + 1, maxY) - fmax(y, minY);
    for (size_t x = (size_t) minX; x < maxX; x++) {
      CGFloat weight = height * (fmin(x + 1, maxX) - fmax(x, minX));
      const Pixel *pixel = &pixels[y * image->width + x];
      red += weight * pixel->red;
      green += weight * pixel->green;
      blue += weight * pixel->blue;
      alpha += weight * pixel->alpha;
      sum += weight;
    }
  }
  return (Pixel) {(uint8_t) lround(red / sum), (uint8_t) lround(green / sum), (uint8_t) lround(blue / sum), (uint8_t) lround(alpha / sum)};
}

static Pixel cover(Pixel pixel, int coverage) {
  return (Pixel) {pixel.red * coverage / 255, pixel.green * coverage / 255, pixel.blue * coverage / 255, pixel.alpha * coverage / 255};
}

/** An image of the same size is drawn exactly, the colors of a scaled one come only close to those of a device, which has other filters. */
void CGContextDrawImage(CGContextRef context, CGRect rect, CGImageRef image) {
  TRACE("context=%p, image=%p, x=%f, y=%f, width=%f, height=%f", context, image, rect.origin.x, rect.origin.y, rect.size.width, rect.size.height);
  if (!context || !image || CGRectIsEmpty(rect)) {
    return;
  }
  Format format;
  if (!getFormat(image->space, image->bitsPerComponent, image->bitsPerPixel, image->info, &format)) {
    PRINT_CALL("unsupported: bitsPerComponent=%zu, bitsPerPixel=%zu, info=0x%x", image->bitsPerComponent, image->bitsPerPixel, image->info);
    return;
  }
  Pixel *pixels = malloc(image->width * image->height * sizeof(Pixel));
  for (size_t y = 0; y < image->height; y++) {
    for (size_t x = 0; x < image->width; x++) {
      pixels[y * image->width + x] = readPixel((uint8_t *) image->provider->bytes + y * image->bytesPerRow + x * format.size, &format, isGray(context));
    }
  }
  rect = CGRectStandardize(rect);
  CGAffineTransform toUser = CGAffineTransformMake(rect.size.width / image->width, 0, 0, -rect.size.height / image->height, rect.origin.x, rect.origin.y + rect.size.height);
  CGAffineTransform toImage = CGAffineTransformInvert(CGAffineTransformConcat(toUser, toBitmap(context)));
  CGFloat width = fabs(toImage.a) + fabs(toImage.c), height = fabs(toImage.b) + fabs(toImage.d); // of a pixel of the bitmap in the image
  bool nearest = context->state->quality == kCGInterpolationNone;
  forPixels(context, rect, ^(size_t x, size_t y, uint8_t *pixel, int coverage) {
    CGPoint center = CGPointApplyAffineTransform(CGPointMake(x + 0.5, y + 0.5), toImage);
    center = CGPointMake(fmin(fmax(center.x, 0), image->width), fmin(fmax(center.y, 0), image->height)); // of a pixel at the edge it can be outside
    if (nearest) {
      size_t column = MIN((size_t) center.x, image->width - 1), row = MIN((size_t) center.y, image->height - 1);
      blend(context, pixel, cover(pixels[row * image->width + column], coverage), coverage);
    } else {
      CGFloat halfWidth = fmax(width, 1) / 2, halfHeight = fmax(height, 1) / 2;
      Pixel mean = average(pixels, image, center.x - halfWidth, center.y - halfHeight, center.x + halfWidth, center.y + halfHeight);
      blend(context, pixel, cover(mean, coverage), coverage);
    }
  });
  free(pixels);
}
