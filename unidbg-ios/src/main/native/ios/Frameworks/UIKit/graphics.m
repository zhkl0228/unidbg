#import "graphics.h"
#import <pthread.h>
#import <zlib.h>

// Colors, images and drawing. What a device gives was sampled with UIKit of macOS.

static CGContextRef currentContext();

@implementation UIColor {
  CGColorRef color;
  DynamicProvider provider; // of a color that depends on the traits, or nil
}

static UIColor *named(NSString *name, CGColorRef (^create)()) {
  static NSMutableDictionary *colors;
  @synchronized ([UIColor class]) {
    if (!colors) {
      colors = [[NSMutableDictionary alloc] init];
    }
    UIColor *color = colors[name];
    if (!color) {
      CGColorRef ref = create();
      colors[name] = color = [[[UIColor alloc] initWithCGColor:ref] autorelease];
      CGColorRelease(ref);
    }
    return color;
  }
}

static CGColorRef createColor(CFStringRef name, const CGFloat *components) {
  CGColorSpaceRef space = CGColorSpaceCreateWithName(name);
  CGColorRef color = CGColorCreate(space, components);
  CGColorSpaceRelease(space);
  return color;
}

static CGColorRef createWhite(CGFloat white, CGFloat alpha) {
  return createColor(kCGColorSpaceExtendedGray, (CGFloat[]) {white, alpha});
}

static CGColorRef createRGB(CGFloat red, CGFloat green, CGFloat blue, CGFloat alpha) {
  return createColor(kCGColorSpaceExtendedSRGB, (CGFloat[]) {red, green, blue, alpha});
}

#define NAMED(name, ref) + (UIColor *)name { return named(@#name, ^{ return ref; }); }
NAMED(clearColor, createWhite(0, 0))
NAMED(blackColor, createWhite(0, 1))
NAMED(darkGrayColor, createWhite(1 / 3.0, 1))
NAMED(grayColor, createWhite(0.5, 1))
NAMED(lightGrayColor, createWhite(2 / 3.0, 1))
NAMED(whiteColor, createWhite(1, 1))
NAMED(redColor, createRGB(1, 0, 0, 1))
NAMED(greenColor, createRGB(0, 1, 0, 1))
NAMED(blueColor, createRGB(0, 0, 1, 1))
NAMED(cyanColor, createRGB(0, 1, 1, 1))
NAMED(yellowColor, createRGB(1, 1, 0, 1))
NAMED(magentaColor, createRGB(1, 0, 1, 1))
NAMED(orangeColor, createRGB(1, 0.5, 0, 1))
NAMED(purpleColor, createRGB(0.5, 0, 0.5, 1))
NAMED(brownColor, createRGB(0.6, 0.4, 0.2, 1))

+ (UIColor *)colorWithWhite:(CGFloat)white alpha:(CGFloat)alpha {
  return [[[self alloc] initWithWhite:white alpha:alpha] autorelease];
}
+ (UIColor *)colorWithRed:(CGFloat)red green:(CGFloat)green blue:(CGFloat)blue alpha:(CGFloat)alpha {
  return [[[self alloc] initWithRed:red green:green blue:blue alpha:alpha] autorelease];
}
+ (UIColor *)colorWithHue:(CGFloat)hue saturation:(CGFloat)saturation brightness:(CGFloat)brightness alpha:(CGFloat)alpha {
  return [[[self alloc] initWithHue:hue saturation:saturation brightness:brightness alpha:alpha] autorelease];
}
+ (UIColor *)colorWithCGColor:(CGColorRef)color {
  return [[[self alloc] initWithCGColor:color] autorelease];
}
+ (UIColor *)colorWithDynamicProvider:(DynamicProvider)provider {
  return [[[self alloc] initWithDynamicProvider:provider] autorelease];
}
// Asset catalogs cannot be read, so every name has a color that is clear
+ (UIColor *)colorNamed:(NSString *)name inBundle:(NSBundle *)bundle compatibleWithTraitCollection:(UITraitCollection *)traits {
  return [self clearColor];
}

- (UIColor *)init {
  return [self initWithWhite:0 alpha:0];
}
- (UIColor *)initWithCGColor:(CGColorRef)ref {
  if (self = [super init]) {
    color = CGColorRetain(ref);
  }
  return self;
}
- (UIColor *)initWithWhite:(CGFloat)white alpha:(CGFloat)alpha {
  CGColorRef ref = createWhite(white, alpha);
  self = [self initWithCGColor:ref];
  CGColorRelease(ref);
  return self;
}
- (UIColor *)initWithRed:(CGFloat)red green:(CGFloat)green blue:(CGFloat)blue alpha:(CGFloat)alpha {
  CGColorRef ref = createRGB(red, green, blue, alpha);
  self = [self initWithCGColor:ref];
  CGColorRelease(ref);
  return self;
}
- (UIColor *)initWithHue:(CGFloat)hue saturation:(CGFloat)saturation brightness:(CGFloat)brightness alpha:(CGFloat)alpha {
  CGFloat part[3];
  for (int i = 0; i < 3; i++) { // the distance from red, green and blue on the circle of the hues
    CGFloat position = fmod(hue * 6 + (CGFloat[]) {0, 4, 2}[i], 6);
    part[i] = brightness * (1 - saturation * (1 - fmin(fmax(fabs(position - 3) - 1, 0), 1)));
  }
  return [self initWithRed:part[0] green:part[1] blue:part[2] alpha:alpha];
}
- (UIColor *)initWithDynamicProvider:(DynamicProvider)block {
  if (self = [super init]) {
    provider = [block copy];
  }
  return self;
}
- (void)dealloc {
  CGColorRelease(color);
  [provider release];
  [super dealloc];
}
- (id)copyWithZone:(NSZone *)zone {
  return [self retain];
}
- (UIColor *)resolvedColorWithTraitCollection:(UITraitCollection *)traits {
  return provider ? [provider(traits) resolvedColorWithTraitCollection:traits] : self;
}
- (CGColorRef)CGColor {
  return provider ? [self resolvedColorWithTraitCollection:[UITraitCollection currentTraitCollection]].CGColor : color;
}
- (UIColor *)colorWithAlphaComponent:(CGFloat)alpha {
  CGColorRef ref = CGColorCreateCopyWithAlpha(self.CGColor, alpha);
  UIColor *result = [UIColor colorWithCGColor:ref];
  CGColorRelease(ref);
  return result;
}
- (BOOL)getRed:(CGFloat *)red green:(CGFloat *)green blue:(CGFloat *)blue alpha:(CGFloat *)alpha {
  const CGFloat *components = CGColorGetComponents(self.CGColor);
  bool gray = CGColorGetNumberOfComponents(self.CGColor) == 2;
  CGFloat values[] = {components[0], components[gray ? 0 : 1], components[gray ? 0 : 2], components[gray ? 1 : 3]}, *into[] = {red, green, blue, alpha};
  for (int i = 0; i < 4; i++) {
    if (into[i]) {
      *into[i] = values[i];
    }
  }
  return YES;
}
static CGFloat toLinear(CGFloat value) {
  return value <= 0.04045 ? value / 12.92 : pow((value + 0.055) / 1.055, 2.4);
}
- (BOOL)getWhite:(CGFloat *)white alpha:(CGFloat *)alpha {
  CGFloat red, green, blue;
  [self getRed:&red green:&green blue:&blue alpha:alpha];
  if (white) {
    CGFloat linear = 0.2225045 * toLinear(red) + 0.7168786 * toLinear(green) + 0.0606169 * toLinear(blue);
    *white = red == green && green == blue ? red : linear <= 0.0031308 ? linear * 12.92 : 1.055 * pow(linear, 1 / 2.4) - 0.055;
  }
  return YES;
}
- (BOOL)getHue:(CGFloat *)hue saturation:(CGFloat *)saturation brightness:(CGFloat *)brightness alpha:(CGFloat *)alpha {
  CGFloat red, green, blue;
  [self getRed:&red green:&green blue:&blue alpha:alpha];
  CGFloat most = fmax(red, fmax(green, blue)), range = most - fmin(red, fmin(green, blue));
  if (hue) {
    CGFloat sixth = range == 0 ? 0 : most == red ? fmod((green - blue) / range + 6, 6) : most == green ? (blue - red) / range + 2 : (red - green) / range + 4;
    *hue = sixth / 6;
  }
  if (saturation) {
    *saturation = most == 0 ? 0 : range / most;
  }
  if (brightness) {
    *brightness = most;
  }
  return YES;
}
- (void)setFill {
  CGContextRef context = currentContext();
  if (context) {
    CGContextSetFillColorWithColor(context, self.CGColor);
  }
}
- (void)set {
  [self setFill];
}
- (BOOL)isEqual:(id)object {
  if (![object isKindOfClass:[UIColor class]] || provider) {
    return object == self;
  }
  return CGColorEqualToColor(color, ((UIColor *) object)->color);
}
- (NSUInteger)hash {
  return provider ? [super hash] : CFHash(color);
}
- (NSString *)description {
  if (provider) {
    return [NSString stringWithFormat:@"<UIDynamicProviderColor: %p; provider = %@>", self, provider];
  }
  const CGFloat *part = CGColorGetComponents(color);
  return CGColorGetNumberOfComponents(color) == 2 ? [NSString stringWithFormat:@"UIExtendedGrayColorSpace %g %g", part[0], part[1]] :
    [NSString stringWithFormat:@"UIExtendedSRGBColorSpace %g %g %g %g", part[0], part[1], part[2], part[3]];
}
@end

@implementation UIImage
@synthesize accessibilityIdentifier;

static NSString *withScale(NSString *path, int scale) {
  NSString *name = [[path stringByDeletingPathExtension] stringByAppendingFormat:@"@%dx", scale];
  return [name stringByAppendingPathExtension:path.pathExtension];
}

/** The file for the screen, which can have another scale in its name and an extension that was left out. */
static NSString *findFile(NSString *path) {
  if (!path) { // the program has no bundle
    return nil;
  }
  if (path.pathExtension.length == 0) {
    path = [path stringByAppendingPathExtension:@"png"];
  }
  for (NSString *file in @[withScale(path, 2), path, withScale(path, 3)]) {
    if ([[NSFileManager defaultManager] fileExistsAtPath:file]) {
      return file;
    }
  }
  return nil;
}

+ (UIImage *)imageNamed:(NSString *)name {
  return [self imageNamed:name inBundle:nil compatibleWithTraitCollection:nil];
}
+ (UIImage *)imageNamed:(NSString *)name inBundle:(NSBundle *)bundle compatibleWithTraitCollection:(UITraitCollection *)traits {
  return name ? [self imageWithContentsOfFile:[(bundle ?: [NSBundle mainBundle]).resourcePath stringByAppendingPathComponent:name]] : nil;
}
+ (UIImage *)imageWithContentsOfFile:(NSString *)path {
  return [[[self alloc] initWithContentsOfFile:path] autorelease];
}
+ (UIImage *)imageWithData:(NSData *)data {
  return [[[self alloc] initWithData:data] autorelease];
}
+ (UIImage *)imageWithData:(NSData *)data scale:(CGFloat)scale {
  return [[[self alloc] initWithData:data scale:scale] autorelease];
}
+ (UIImage *)imageWithCGImage:(CGImageRef)image {
  return [[[self alloc] initWithCGImage:image] autorelease];
}
+ (UIImage *)imageWithCGImage:(CGImageRef)image scale:(CGFloat)scale orientation:(UIImageOrientation)orientation {
  return [[[self alloc] initWithCGImage:image scale:scale orientation:orientation] autorelease];
}

- (UIImage *)init {
  if (self = [super init]) {
    _scale = 1;
  }
  return self;
}
- (UIImage *)initWithCGImage:(CGImageRef)image {
  return [self initWithCGImage:image scale:1 orientation:UIImageOrientationUp];
}
- (UIImage *)initWithCGImage:(CGImageRef)image scale:(CGFloat)scale orientation:(UIImageOrientation)orientation {
  if (!image) {
    [self release];
    return nil;
  }
  if (self = [super init]) {
    _CGImage = CGImageRetain(image);
    _scale = scale;
    _imageOrientation = orientation;
  }
  return self;
}
- (UIImage *)initWithData:(NSData *)data {
  return [self initWithData:data scale:1];
}
- (UIImage *)initWithData:(NSData *)data scale:(CGFloat)scale {
  CGDataProviderRef provider = CGDataProviderCreateWithCFData((CFDataRef) data);
  CGImageRef image = CGImageCreateWithPNGDataProvider(provider, NULL, false, kCGRenderingIntentDefault);
  CGDataProviderRelease(provider);
  self = [self initWithCGImage:image scale:scale orientation:UIImageOrientationUp];
  CGImageRelease(image);
  return self;
}
- (UIImage *)initWithContentsOfFile:(NSString *)path {
  NSString *file = findFile(path), *name = [file stringByDeletingPathExtension];
  return [self initWithData:[NSData dataWithContentsOfFile:file] scale:[name hasSuffix:@"@2x"] ? 2 : [name hasSuffix:@"@3x"] ? 3 : 1];
}
- (void)dealloc {
  CGImageRelease(_CGImage);
  self.accessibilityIdentifier = nil;
  [super dealloc];
}
- (CGSize)size {
  CGFloat width = CGImageGetWidth(_CGImage) / _scale, height = CGImageGetHeight(_CGImage) / _scale;
  bool turned = _imageOrientation == UIImageOrientationLeft || _imageOrientation == UIImageOrientationRight
    || _imageOrientation == UIImageOrientationLeftMirrored || _imageOrientation == UIImageOrientationRightMirrored;
  return turned ? CGSizeMake(height, width) : CGSizeMake(width, height);
}
- (void)drawAtPoint:(CGPoint)point {
  CGSize size = self.size;
  [self drawInRect:CGRectMake(point.x, point.y, size.width, size.height)];
}
- (void)drawInRect:(CGRect)rect {
  if (_imageOrientation != UIImageOrientationUp) {
    NSLog(@"-[UIImage drawInRect:] draws an image of the orientation %ld as it is stored", (long) _imageOrientation);
  }
  CGContextRef context = currentContext();
  if (context) {
    CGContextSaveGState(context); // whose y grows downwards
    CGContextTranslateCTM(context, 0, 2 * rect.origin.y + rect.size.height);
    CGContextScaleCTM(context, 1, -1);
    CGContextDrawImage(context, rect, _CGImage);
    CGContextRestoreGState(context);
  }
}
- (UIImage *)resizableImageWithCapInsets:(UIEdgeInsets)capInsets {
  return self;
}
- (UITraitCollection *)traitCollection {
  return [UITraitCollection currentTraitCollection];
}
- (UIImageAsset *)imageAsset {
  return [[UIImageAsset new] autorelease];
}
@end

@implementation UIImageAsset
- (UIImage *)imageWithTraitCollection:(UITraitCollection *)traits {
  return [[UIImage new] autorelease];
}
- (void)registerImage:(UIImage *)image withTraitCollection:(UITraitCollection *)traits {
}
@end

#pragma mark - PNG

static void appendNumber(NSMutableData *data, uint32_t number) {
  number = htonl(number);
  [data appendBytes:&number length:4];
}

static void appendChunk(NSMutableData *png, const char *type, NSData *content) {
  appendNumber(png, (uint32_t) content.length);
  [png appendBytes:type length:4];
  [png appendData:content];
  appendNumber(png, (uint32_t) crc32(crc32(0, (const Bytef *) type, 4), content.bytes, (uInt) content.length));
}

/** Always with 8 bits for each of red, green, blue and alpha. */
NSData *UIImagePNGRepresentation(UIImage *image) {
  CGImageRef ref = image.CGImage;
  if (!ref) {
    return nil;
  }
  size_t width = CGImageGetWidth(ref), height = CGImageGetHeight(ref);
  CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
  CGContextRef context = CGBitmapContextCreate(NULL, width, height, 8, width * 4, space, kCGImageAlphaPremultipliedLast);
  CGColorSpaceRelease(space);
  CGContextDrawImage(context, CGRectMake(0, 0, width, height), ref);
  uint8_t *pixels = CGBitmapContextGetData(context);
  NSMutableData *rows = [NSMutableData dataWithLength:(1 + width * 4) * height];
  uint8_t *row = rows.mutableBytes;
  for (size_t y = 0; y < height; y++) {
    *row++ = 0; // no filter
    for (size_t x = 0; x < width; x++, row += 4, pixels += 4) {
      uint8_t alpha = row[3] = pixels[3];
      for (int part = 0; part < 3; part++) {
        row[part] = alpha == 0 || alpha == 255 ? pixels[part] : (uint8_t) lround(fmin(pixels[part] * 255.0 / alpha, 255));
      }
    }
  }
  CGContextRelease(context);
  uLongf size = compressBound(rows.length);
  NSMutableData *packed = [NSMutableData dataWithLength:size];
  compress(packed.mutableBytes, &size, rows.bytes, rows.length);
  packed.length = size;
  NSMutableData *header = [NSMutableData data], *png = [NSMutableData dataWithBytes:"\x89PNG\r\n\x1a\n" length:8];
  appendNumber(header, (uint32_t) width);
  appendNumber(header, (uint32_t) height);
  [header appendBytes:"\x08\x06\0\0" length:5];
  appendChunk(png, "IHDR", header);
  appendChunk(png, "IDAT", packed);
  appendChunk(png, "IEND", [NSData data]);
  return png;
}

#pragma mark - Contexts

typedef struct ImageContext {
  CGContextRef context;
  CGFloat scale; // 0 for one that was pushed
  struct ImageContext *below;
} ImageContext;

/** Every thread has contexts of its own. */
static pthread_key_t topKey() {
  static pthread_key_t key;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    pthread_key_create(&key, NULL);
  });
  return key;
}

static ImageContext *getTop() {
  return pthread_getspecific(topKey());
}

static CGContextRef currentContext() {
  ImageContext *top = getTop();
  return top ? top->context : NULL;
}

CGContextRef UIGraphicsGetCurrentContext() {
  return currentContext();
}

static void push(CGContextRef context, CGFloat scale) {
  ImageContext *entry = malloc(sizeof(ImageContext));
  *entry = (ImageContext) {CGContextRetain(context), scale, getTop()};
  pthread_setspecific(topKey(), entry);
}

static void pop() {
  ImageContext *entry = getTop();
  if (entry) {
    pthread_setspecific(topKey(), entry->below);
    CGContextRelease(entry->context);
    free(entry);
  }
}

void UIGraphicsPushContext(CGContextRef context) {
  push(context, 0);
}

void UIGraphicsPopContext() {
  pop();
}

void UIGraphicsBeginImageContextWithOptions(CGSize size, BOOL opaque, CGFloat scale) {
  scale = scale ? scale : SCREEN_SCALE;
  size_t width = (size_t) ceil(size.width * scale), height = (size_t) ceil(size.height * scale);
  CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
  CGContextRef context = CGBitmapContextCreate(NULL, width, height, 8, 0, space, (opaque ? kCGImageAlphaNoneSkipFirst : kCGImageAlphaPremultipliedFirst) | kCGBitmapByteOrder32Little);
  CGColorSpaceRelease(space);
  if (context) {
    CGContextTranslateCTM(context, 0, height);
    CGContextScaleCTM(context, scale, -scale);
  }
  push(context, scale);
  CGContextRelease(context);
}

void UIGraphicsBeginImageContext(CGSize size) {
  UIGraphicsBeginImageContextWithOptions(size, NO, 1);
}

UIImage *UIGraphicsGetImageFromCurrentImageContext() {
  ImageContext *top = getTop();
  if (!top || !top->scale) {
    return nil;
  }
  CGImageRef image = CGBitmapContextCreateImage(top->context);
  UIImage *result = [[[UIImage alloc] initWithCGImage:image scale:top->scale orientation:UIImageOrientationUp] autorelease];
  CGImageRelease(image);
  return result;
}

void UIGraphicsEndImageContext() {
  pop();
}

void UIRectFill(CGRect rect) {
  if (currentContext()) {
    CGContextSaveGState(currentContext());
    CGContextSetBlendMode(currentContext(), kCGBlendModeCopy);
    CGContextFillRect(currentContext(), rect);
    CGContextRestoreGState(currentContext());
  }
}

#pragma mark - Geometry

NSString *NSStringFromCGPoint(CGPoint point) {
  return [NSString stringWithFormat:@"{%.17g, %.17g}", point.x, point.y];
}

NSString *NSStringFromCGSize(CGSize size) {
  return [NSString stringWithFormat:@"{%.17g, %.17g}", size.width, size.height];
}

NSString *NSStringFromCGRect(CGRect rect) {
  return [NSString stringWithFormat:@"{%@, %@}", NSStringFromCGPoint(rect.origin), NSStringFromCGSize(rect.size)];
}

NSString *NSStringFromUIEdgeInsets(UIEdgeInsets insets) {
  return [NSString stringWithFormat:@"{%.17g, %.17g, %.17g, %.17g}", insets.top, insets.left, insets.bottom, insets.right];
}

NSString *NSStringFromCGAffineTransform(CGAffineTransform t) {
  return [NSString stringWithFormat:@"[%.17g, %.17g, %.17g, %.17g, %.17g, %.17g]", t.a, t.b, t.c, t.d, t.tx, t.ty];
}

CGPoint CGPointFromString(NSString *text) {
  CGPoint point = CGPointZero;
  return sscanf(text.UTF8String, " { %lf , %lf }", &point.x, &point.y) == 2 ? point : CGPointZero;
}

CGSize CGSizeFromString(NSString *text) {
  CGPoint size = CGPointFromString(text);
  return CGSizeMake(size.x, size.y);
}

CGRect CGRectFromString(NSString *text) {
  CGRect rect = CGRectZero;
  return sscanf(text.UTF8String, " { { %lf , %lf } , { %lf , %lf } }", &rect.origin.x, &rect.origin.y, &rect.size.width, &rect.size.height) == 4 ? rect : CGRectZero;
}

@implementation NSValue (NSValueUIGeometryExtensions)
#define VALUE(type, name) \
+ (NSValue *)valueWith##name:(type)value { \
  return [NSValue valueWithBytes:&value objCType:@encode(type)]; \
} \
- (type)name##Value { \
  type value; \
  [self getValue:&value]; \
  return value; \
}
VALUE(CGPoint, CGPoint)
VALUE(CGSize, CGSize)
VALUE(CGRect, CGRect)
VALUE(CGAffineTransform, CGAffineTransform)
VALUE(UIEdgeInsets, UIEdgeInsets)
@end
