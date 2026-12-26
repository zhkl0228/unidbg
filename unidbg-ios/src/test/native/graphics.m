#import <UIKit/UIKit.h>
#import "io_test.h"

// CoreGraphics and UIKit as far as the stand-ins have them. The functions run the same on a Mac, built for Mac Catalyst.

// 3 x 2, with alpha: ff0000ff 00ff0080 0000ff40 / 0a141eff c86432c8 4d586300
static const unsigned char rgba_png[] = {
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x03,
  0x00, 0x00, 0x00, 0x02, 0x08, 0x06, 0x00, 0x00, 0x00, 0x9d, 0x74, 0x66, 0x1a, 0x00, 0x00, 0x00, 0x1f, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0, 0x1f, 0x08, 0x1b, 0x80, 0x94, 0x03, 0x03, 0x97, 0x88, 0xdc, 0xff, 0x13,
  0x29, 0x46, 0x27, 0x7c, 0x23, 0x92, 0x19, 0x00, 0x7a, 0xd1, 0x09, 0x26, 0x67, 0x64, 0xa0, 0x22, 0x00, 0x00, 0x00, 0x00,
  0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};
// 2 x 2, without: ff0000 00ff00 / 0000ff 0a141e
static const unsigned char rgb_png[] = {
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x02,
  0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00, 0x00, 0xfd, 0xd4, 0x9a, 0x73, 0x00, 0x00, 0x00, 0x13, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xc0, 0x00, 0xc2, 0x0c, 0xff, 0xb9, 0x44, 0xe4, 0x00, 0x1a, 0x58, 0x03, 0x3a,
  0x56, 0x63, 0xa2, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};
// 2 x 2: 00 80 / c8 ff
static const unsigned char gray_png[] = {
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x02,
  0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x00, 0x00, 0x00, 0x57, 0xdd, 0x52, 0xf8, 0x00, 0x00, 0x00, 0x0e, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0x60, 0x68, 0x60, 0x38, 0xf1, 0x1f, 0x00, 0x04, 0x95, 0x02, 0x48, 0x11, 0xa8, 0xf6, 0xe3, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};
// 2 x 1, with alpha: c880 32ff
static const unsigned char gray_alpha_png[] = {
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x02,
  0x00, 0x00, 0x00, 0x01, 0x08, 0x04, 0x00, 0x00, 0x00, 0x5e, 0x2b, 0xb7, 0x01, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0x38, 0xd1, 0x60, 0xf4, 0x1f, 0x00, 0x06, 0x08, 0x02, 0x7a, 0x61, 0x7f, 0xb3, 0xfa, 0x00, 0x00,
  0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};
// 3 x 1 with a palette, whose first color is half transparent
static const unsigned char palette_png[] = {
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x03,
  0x00, 0x00, 0x00, 0x01, 0x08, 0x03, 0x00, 0x00, 0x00, 0x2c, 0x3e, 0xe4, 0x86, 0x00, 0x00, 0x00, 0x09, 0x50, 0x4c, 0x54,
  0x45, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x01, 0x02, 0x03, 0xaa, 0xb5, 0x7b, 0x08, 0x00, 0x00, 0x00, 0x01, 0x74, 0x52,
  0x4e, 0x53, 0x80, 0xad, 0x5e, 0x5b, 0x46, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0x60,
  0x64, 0x02, 0x00, 0x00, 0x08, 0x00, 0x04, 0x36, 0xe0, 0xb0, 0xa6, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82
};

static bool is_hex(const void *data, size_t size, const char *hex) {
  char text[3];
  for (size_t i = 0; i < size; i++) {
    while (*hex == ' ') {
      hex++;
    }
    snprintf(text, sizeof(text), "%02x", ((const unsigned char *) data)[i]);
    if (strncmp(text, hex, 2) != 0) {
      fprintf(stderr, "byte %zu of %zu is %s, not %.2s\n", i, size, text, hex);
      return false;
    }
    hex += 2;
  }
  return *hex == 0;
}

static CGImageRef create_image(const void *data, size_t size) {
  CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, data, size, NULL);
  CGImageRef image = CGImageCreateWithPNGDataProvider(provider, NULL, false, kCGRenderingIntentDefault);
  CGDataProviderRelease(provider);
  return image;
}

#define IMAGE(name) create_image(name##_png, sizeof(name##_png))

static bool has_data(CGImageRef image, const char *hex) {
  CFDataRef data = CGDataProviderCopyData(CGImageGetDataProvider(image));
  bool same = is_hex(CFDataGetBytePtr(data), CFDataGetLength(data), hex);
  CFRelease(data);
  return same;
}

static bool is_rect(CGRect rect, CGFloat x, CGFloat y, CGFloat width, CGFloat height) {
  return rect.origin.x == x && rect.origin.y == y && rect.size.width == width && rect.size.height == height;
}

API int cg_rects() {
  CGRect square = CGRectMake(0, 0, 4, 4), negative = CGRectMake(5, 5, -3, -2);
  CHECK(CGRectGetWidth(negative) == 3 && CGRectGetHeight(negative) == 2 && CGRectGetMinX(negative) == 2 && CGRectGetMaxX(negative) == 5 && CGRectGetMidX(negative) == 3.5);
  CHECK(CGRectGetMinY(negative) == 3 && CGRectGetMaxY(negative) == 5 && CGRectGetMidY(negative) == 4);
  CHECK(is_rect(CGRectStandardize(negative), 2, 3, 3, 2) && is_rect(CGRectIntegral(CGRectMake(1.2, 1.7, 2.1, 2.1)), 1, 1, 3, 3));
  CHECK(CGRectEqualToRect(negative, CGRectMake(2, 3, 3, 2)) && !CGRectEqualToRect(CGRectMake(1, 2, 3, 4), CGRectMake(1, 2, 3, 5)));
  CHECK(CGPointEqualToPoint(CGPointZero, CGPointMake(0, 0)) && !CGSizeEqualToSize(CGSizeZero, CGSizeMake(0, 1)));
  CHECK(CGRectIsNull(CGRectNull) && is_rect(CGRectNull, INFINITY, INFINITY, 0, 0) && CGRectIsEmpty(CGRectNull) && CGRectIsEmpty(CGRectZero) && !CGRectIsEmpty(square));
  CHECK(CGRectIsInfinite(CGRectInfinite) && !CGRectIsInfinite(square) && CGRectContainsRect(CGRectInfinite, square));
  CHECK(is_rect(CGRectIntersection(square, CGRectMake(2, 2, 4, 4)), 2, 2, 2, 2) && CGRectIsNull(CGRectIntersection(CGRectMake(0, 0, 1, 1), CGRectMake(2, 2, 4, 4))));
  CHECK(is_rect(CGRectUnion(CGRectMake(0, 0, 1, 1), CGRectMake(2, 2, 4, 4)), 0, 0, 6, 6) && is_rect(CGRectUnion(CGRectNull, square), 0, 0, 4, 4));
  CHECK(is_rect(CGRectInset(square, 1, 1), 1, 1, 2, 2) && CGRectIsNull(CGRectInset(square, 3, 1)) && is_rect(CGRectOffset(negative, 1, 1), 3, 4, 3, 2));
  CHECK(!CGRectContainsPoint(square, CGPointMake(4, 4)) && CGRectContainsPoint(square, CGPointZero) && CGRectContainsRect(square, square));
  CHECK(!CGRectIntersectsRect(square, CGRectMake(4, 0, 4, 4)) && CGRectIntersectsRect(square, CGRectMake(3, 3, 4, 4)));
  return 0;
}

API int cg_values() {
  CGRect rect = CGRectMake(1, 2, 10, 20), slice, remainder;
  CGRectDivide(rect, &slice, &remainder, 3, CGRectMinXEdge);
  CHECK(is_rect(slice, 1, 2, 3, 20) && is_rect(remainder, 4, 2, 7, 20));
  CGRectDivide(rect, &slice, &remainder, 3, CGRectMaxXEdge);
  CHECK(is_rect(slice, 8, 2, 3, 20) && is_rect(remainder, 1, 2, 7, 20));
  CGRectDivide(rect, &slice, &remainder, 5, CGRectMinYEdge);
  CHECK(is_rect(slice, 1, 2, 10, 5) && is_rect(remainder, 1, 7, 10, 15));
  CGRectDivide(rect, &slice, &remainder, 5, CGRectMaxYEdge);
  CHECK(is_rect(slice, 1, 17, 10, 5) && is_rect(remainder, 1, 2, 10, 15));
  CGRectDivide(rect, &slice, &remainder, 30, CGRectMinXEdge); // more than there is
  CHECK(is_rect(slice, 1, 2, 10, 20) && is_rect(remainder, 11, 2, 0, 20));
  CGRectDivide(rect, &slice, &remainder, -1, CGRectMinXEdge);
  CHECK(is_rect(slice, 1, 2, 0, 20) && is_rect(remainder, 1, 2, 10, 20));

  CFDictionaryRef dictionary = CGRectCreateDictionaryRepresentation(rect);
  CHECK([(__bridge NSDictionary *) dictionary isEqual:@{@"X": @1, @"Y": @2, @"Width": @10, @"Height": @20}]);
  CGPoint point = CGPointZero;
  CGSize size = CGSizeZero;
  CHECK(CGRectMakeWithDictionaryRepresentation(dictionary, &slice) && CGRectEqualToRect(slice, rect));
  CHECK(CGPointMakeWithDictionaryRepresentation(dictionary, &point) && point.x == 1 && point.y == 2);
  CHECK(CGSizeMakeWithDictionaryRepresentation(dictionary, &size) && size.width == 10 && size.height == 20);
  CFRelease(dictionary);
  dictionary = CGPointCreateDictionaryRepresentation(CGPointMake(1.5, -2));
  CHECK([(__bridge NSDictionary *) dictionary isEqual:@{@"X": @1.5, @"Y": @-2}] && !CGRectMakeWithDictionaryRepresentation(dictionary, &slice));
  CHECK(!CGSizeMakeWithDictionaryRepresentation(dictionary, &size) && !CGPointMakeWithDictionaryRepresentation(NULL, &point));
  CFRelease(dictionary);
  dictionary = CGSizeCreateDictionaryRepresentation(CGSizeMake(3, 4));
  CHECK([(__bridge NSDictionary *) dictionary isEqual:@{@"Width": @3, @"Height": @4}]);
  CFRelease(dictionary);
  return 0;
}

static bool is_near(CGFloat one, CGFloat other) {
  return fabs(one - other) < 1e-9;
}

API int cg_transforms() {
  CGAffineTransform transform = CGAffineTransformRotate(CGAffineTransformScale(CGAffineTransformMakeTranslation(10, 20), 2, 3), M_PI_2);
  CHECK(is_near(transform.a, 0) && is_near(transform.b, 3) && is_near(transform.c, -2) && is_near(transform.d, 0) && transform.tx == 10 && transform.ty == 20);
  CGPoint point = CGPointApplyAffineTransform(CGPointMake(1, 2), transform);
  CHECK(is_near(point.x, 6) && is_near(point.y, 23));
  CGRect rect = CGRectApplyAffineTransform(CGRectMake(0, 0, 2, 1), transform);
  CHECK(is_near(rect.origin.x, 8) && is_near(rect.origin.y, 20) && is_near(rect.size.width, 2) && is_near(rect.size.height, 6));
  CGSize size = CGSizeApplyAffineTransform(CGSizeMake(1, 2), transform);
  CHECK(is_near(size.width, -4) && is_near(size.height, 3));
  point = CGPointApplyAffineTransform(point, CGAffineTransformInvert(transform));
  CHECK(is_near(point.x, 1) && is_near(point.y, 2));
  CGAffineTransform flat = CGAffineTransformMake(1, 2, 2, 4, 5, 6);
  CHECK(CGAffineTransformEqualToTransform(CGAffineTransformInvert(flat), flat));
  CHECK(CGAffineTransformIsIdentity(CGAffineTransformIdentity) && !CGAffineTransformIsIdentity(transform));
  CHECK(CGAffineTransformEqualToTransform(CGAffineTransformTranslate(CGAffineTransformMakeScale(2, 2), 1, 1), CGAffineTransformMake(2, 0, 0, 2, 2, 2)));
  return 0;
}

API int cg_colors() {
  @autoreleasepool {
    CGColorSpaceRef rgb = CGColorSpaceCreateDeviceRGB(), gray = CGColorSpaceCreateDeviceGray(), srgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGColorSpaceRef again = CGColorSpaceCreateDeviceRGB(), extended = CGColorSpaceCreateWithName(kCGColorSpaceExtendedSRGB);
    CHECK(rgb == again && rgb != srgb && CFGetTypeID(rgb) == CGColorSpaceGetTypeID() && !CGColorSpaceCreateWithName(CFSTR("nothing")));
    CHECK(CGColorSpaceGetModel(rgb) == kCGColorSpaceModelRGB && CGColorSpaceGetModel(gray) == kCGColorSpaceModelMonochrome);
    CHECK(CGColorSpaceGetNumberOfComponents(srgb) == 3 && CGColorSpaceGetNumberOfComponents(gray) == 1);
    CHECK([CFBridgingRelease(CGColorSpaceCopyName(rgb)) isEqual:@"kCGColorSpaceDeviceRGB"] && [(__bridge NSString *) kCGColorSpaceSRGB isEqual:@"kCGColorSpaceSRGB"]);

    CGFloat red[] = {1, 0, 0, 1}, half[] = {1, 0, 0, 0.5}, white[] = {1, 1}, outside[] = {2, -1, 0.5, 3};
    CGColorRef one = CGColorCreate(rgb, red), other = CGColorCreate(rgb, red), pale = CGColorCreate(rgb, half), light = CGColorCreate(gray, white), standard = CGColorCreate(srgb, red);
    CHECK(CFGetTypeID(one) == CGColorGetTypeID() && CFGetTypeID(one) != CFGetTypeID(rgb) && CFRetain(one) == one);
    CGColorRelease(one);
    CHECK(CGColorEqualToColor(one, other) && CFEqual(one, other) && CFHash(one) == CFHash(other));
    CHECK(!CGColorEqualToColor(one, pale) && !CGColorEqualToColor(one, light) && !CGColorEqualToColor(one, standard) && !CGColorEqualToColor(one, NULL) && CGColorEqualToColor(NULL, NULL));
    CHECK(CGColorGetNumberOfComponents(one) == 4 && CGColorGetNumberOfComponents(light) == 2 && CGColorGetAlpha(pale) == 0.5 && CGColorGetColorSpace(one) == rgb);
    CGColorRef copy = CGColorCreateCopyWithAlpha(one, 0.5);
    CHECK(CGColorEqualToColor(copy, pale));
    CGColorRef limited = CGColorCreate(rgb, outside), beyond = CGColorCreate(extended, outside);
    const CGFloat *components = CGColorGetComponents(limited);
    CHECK(components[0] == 1 && components[1] == 0 && components[2] == 0.5 && components[3] == 1);
    components = CGColorGetComponents(beyond);
    CHECK(components[0] == 2 && components[1] == -1 && components[2] == 0.5 && components[3] == 1);
    CGColorSpaceRef no_space = NULL;
    CHECK(!CGColorCreate(no_space, red) && CGColorGetNumberOfComponents(NULL) == 0 && !CGColorGetComponents(NULL));
    CHECK([[(__bridge id) one description] hasPrefix:@"<CGColor 0x"] && [[(__bridge id) one description] hasSuffix:@"( 1 0 0 1 )"]);
    CGColorRef all[] = {one, other, pale, light, standard, copy, limited, beyond, NULL};
    for (int i = 0; i < 9; i++) {
      CGColorRelease(all[i]);
    }
    CGColorSpaceRef spaces[] = {rgb, again, gray, srgb, extended, NULL};
    for (int i = 0; i < 6; i++) {
      CGColorSpaceRelease(spaces[i]);
    }
  }
  return 0;
}

static int released;

static void release_data(void *info, const void *data, size_t size) {
  released += info == &released && size == 16;
}

API int cg_images() {
  CGImageRef image = IMAGE(rgba);
  CHECK(CFGetTypeID(image) == CGImageGetTypeID() && CGImageGetWidth(image) == 3 && CGImageGetHeight(image) == 2 && CGImageGetBytesPerRow(image) == 12);
  CHECK(CGImageGetBitsPerComponent(image) == 8 && CGImageGetBitsPerPixel(image) == 32 && CGImageGetAlphaInfo(image) == kCGImageAlphaLast && CGImageGetBitmapInfo(image) == 3);
  CHECK(has_data(image, "ff0000ff 00ff0080 0000ff40 0a141eff c86432c8 4d586300") && !CGImageIsMask(image) && !CGImageGetShouldInterpolate(image));
  CHECK(CFEqual(CGColorSpaceGetName(CGImageGetColorSpace(image)), kCGColorSpaceSRGB));
  CGImageRelease(image);

  image = IMAGE(rgb);
  CHECK(CGImageGetBitsPerPixel(image) == 32 && CGImageGetAlphaInfo(image) == kCGImageAlphaNoneSkipLast && has_data(image, "ff0000ff 00ff00ff 0000ffff 0a141eff"));
  CGImageRef part = CGImageCreateWithImageInRect(image, CGRectMake(1, 0, 1, 2));
  CHECK(CGImageGetWidth(part) == 1 && CGImageGetHeight(part) == 2 && CGImageGetBytesPerRow(part) == 4 && has_data(part, "00ff00ff 0a141eff"));
  CHECK(!CGImageCreateWithImageInRect(image, CGRectMake(5, 5, 1, 1)));
  CGImageRelease(part);
  CGImageRelease(image);

  image = IMAGE(gray);
  CHECK(CGImageGetBitsPerPixel(image) == 8 && CGImageGetAlphaInfo(image) == kCGImageAlphaNone && CGImageGetBytesPerRow(image) == 2 && has_data(image, "0080c8ff"));
  CHECK(CFEqual(CGColorSpaceGetName(CGImageGetColorSpace(image)), kCGColorSpaceGenericGrayGamma2_2));
  CGImageRelease(image);
  image = IMAGE(gray_alpha);
  CHECK(CGImageGetBitsPerPixel(image) == 16 && CGImageGetAlphaInfo(image) == kCGImageAlphaLast && has_data(image, "c88032ff"));
  CGImageRelease(image);
  image = IMAGE(palette);
  CHECK(CGImageGetBitsPerPixel(image) == 32 && CGImageGetAlphaInfo(image) == kCGImageAlphaLast && has_data(image, "ff000080 00ff00ff 010203ff"));
  CGImageRelease(image);

  CHECK(!create_image("abc", 3) && !CGDataProviderCreateWithFilename("/no/such/file"));
  CHECK(CGImageGetWidth(NULL) == 0 && CGImageGetHeight(NULL) == 0);
  CGImageRelease(NULL);

  unsigned char data[16] = {1, 2, 3, 4};
  CGDataProviderRef provider = CGDataProviderCreateWithData(&released, data, sizeof(data), release_data);
  CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
  image = CGImageCreate(2, 2, 8, 32, 8, space, kCGImageAlphaPremultipliedLast, provider, NULL, true, kCGRenderingIntentDefault);
  CGDataProviderRelease(provider);
  CHECK(image && released == 0 && CGImageGetShouldInterpolate(image) && CGImageGetColorSpace(image) == space);
  CGImageRelease(image);
  CHECK(released == 1);
  CGColorSpaceRelease(space);
  return 0;
}

static bool draws(CGImageRef image, size_t width, size_t height, uint32_t info, CGRect rect, int fill, const char *hex) {
  bool gray = info == kCGImageAlphaNone || info == kCGImageAlphaOnly;
  size_t row = width * (gray ? 1 : 4);
  unsigned char *data = memset(malloc(row * height), fill, row * height);
  CGColorSpaceRef space = gray ? CGColorSpaceCreateDeviceGray() : CGColorSpaceCreateDeviceRGB();
  CGContextRef context = CGBitmapContextCreate(data, width, height, 8, row, space, info);
  CGContextDrawImage(context, rect, image);
  bool same = is_hex(data, row * height, hex);
  CGContextRelease(context);
  CGColorSpaceRelease(space);
  free(data);
  return same;
}

API int cg_draw() {
  CGImageRef rgba = IMAGE(rgba), rgb = IMAGE(rgb), gray = IMAGE(gray);
  CGRect all = CGRectMake(0, 0, 3, 2), square = CGRectMake(0, 0, 2, 2);
  const CGBitmapInfo little = kCGBitmapByteOrder32Little;
  CHECK(draws(rgba, 3, 2, kCGImageAlphaPremultipliedLast, all, 0, "ff0000ff 00800080 00004040 0a141eff 9d4e27c8 00000000"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaPremultipliedLast, all, 0xff, "ff0000ff 7fff7fff bfbfffff 0a141eff d4855eff ffffffff"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaPremultipliedLast, all, 0x80, "ff0000ff 40c040c0 6060a0a0 0a141eff b96a43e4 80808080"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaPremultipliedFirst, all, 0, "ffff0000 80008000 40000040 ff0a141e c89d4e27 00000000"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaPremultipliedFirst | little, all, 0, "0000ffff 00800080 40000040 1e140aff 274e9dc8 00000000"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaPremultipliedLast | little, all, 0, "ff0000ff 80008000 40400000 ff1e140a c8274e9d 00000000"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaNoneSkipLast, all, 0, "ff0000ff 008000ff 000040ff 0a141eff 9d4e27ff 000000ff"));
  CHECK(draws(rgba, 3, 2, kCGImageAlphaNoneSkipFirst | little, all, 0, "0000ffff 008000ff 400000ff 1e140aff 274e9dff 000000ff"));
  CHECK(draws(rgb, 2, 2, kCGImageAlphaNone, square, 0, "82dc4613") && draws(gray, 2, 2, kCGImageAlphaNone, square, 0, "0080c8ff"));
  CHECK(draws(gray, 2, 2, kCGImageAlphaPremultipliedLast, square, 0, "000000ff 808080ff c8c8c8ff ffffffff") && draws(rgb, 2, 2, kCGImageAlphaOnly, square, 0, "ffffffff"));
  CHECK(draws(rgb, 3, 3, kCGImageAlphaPremultipliedLast, CGRectMake(1, 0, 2, 2), 0, "00000000 00000000 00000000 00000000 ff0000ff 00ff00ff 00000000 0000ffff 0a141eff"));
  CHECK(draws(rgb, 2, 2, kCGImageAlphaPremultipliedLast, CGRectMake(1, 1, 2, 2), 0, "00000000 0000ffff 00000000 00000000"));
  CGImageRelease(rgba);
  CGImageRelease(rgb);
  CGImageRelease(gray);
  return 0;
}

API int cg_contexts() {
  CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
  unsigned char data[36] = {0};
  CGContextRef context = CGBitmapContextCreate(data, 3, 3, 8, 12, space, kCGImageAlphaPremultipliedLast);
  CHECK(CFGetTypeID(context) == CGContextGetTypeID() && CGBitmapContextGetData(context) == data && CGBitmapContextGetWidth(context) == 3 && CGBitmapContextGetHeight(context) == 3);
  CHECK(CGBitmapContextGetBytesPerRow(context) == 12 && CGBitmapContextGetBitsPerPixel(context) == 32 && CGBitmapContextGetBitsPerComponent(context) == 8);
  CHECK(CGBitmapContextGetAlphaInfo(context) == kCGImageAlphaPremultipliedLast && CGBitmapContextGetColorSpace(context) == space);
  CGContextSetRGBFillColor(context, 1, 0.5, 0, 0.5);
  CGContextFillRect(context, CGRectMake(1, 0, 2, 1));
  CHECK(is_hex(data, 36, "00000000 00000000 00000000 00000000 00000000 00000000 00000000 80400080 80400080"));
  CGContextSetGrayFillColor(context, 1, 1);
  CGContextFillRect(context, CGRectMake(0, 2, 1, 1));
  CGContextClearRect(context, CGRectMake(1, 0, 1, 3));
  CHECK(is_hex(data, 36, "ffffffff 00000000 00000000 00000000 00000000 00000000 00000000 00000000 80400080"));

  CGImageRef image = IMAGE(rgb);
  CGContextSaveGState(context);
  CGContextTranslateCTM(context, 0, 3);
  CGContextScaleCTM(context, 1, -1);
  CGAffineTransform transform = CGContextGetCTM(context);
  CHECK(CGAffineTransformEqualToTransform(transform, CGAffineTransformMake(1, 0, 0, -1, 0, 3)));
  CGContextDrawImage(context, CGRectMake(0, 0, 2, 2), image); // upside down, from the top
  CGContextRestoreGState(context);
  CHECK(CGAffineTransformIsIdentity(CGContextGetCTM(context)));
  CHECK(is_hex(data, 36, "0000ffff 0a141eff 00000000 ff0000ff 00ff00ff 00000000 00000000 00000000 80400080"));

  CGImageRef snapshot = CGBitmapContextCreateImage(context);
  memset(data, 0, sizeof(data));
  CHECK(CGImageGetWidth(snapshot) == 3 && CGImageGetShouldInterpolate(snapshot) && CGImageGetAlphaInfo(snapshot) == kCGImageAlphaPremultipliedLast);
  CHECK(has_data(snapshot, "0000ffff 0a141eff 00000000 ff0000ff 00ff00ff 00000000 00000000 00000000 80400080"));
  CGContextDrawImage(context, CGRectMake(0, 0, 3, 3), snapshot);
  CHECK(is_hex(data, 36, "0000ffff 0a141eff 00000000 ff0000ff 00ff00ff 00000000 00000000 00000000 80400080"));
  CGContextClipToRect(context, CGRectMake(0, 0, 1, 1));
  CGContextFillRect(context, CGRectMake(0, 0, 3, 3));
  CHECK(is_hex(data, 36, "0000ffff 0a141eff 00000000 ff0000ff 00ff00ff 00000000 ffffffff 00000000 80400080"));
  CGContextRelease(context);

  context = CGBitmapContextCreate(NULL, 3, 2, 8, 0, space, kCGImageAlphaPremultipliedLast);
  CHECK(CGBitmapContextGetBytesPerRow(context) == 32 && CGBitmapContextGetData(context));
  CGContextRelease(context);
  CHECK(!CGBitmapContextCreate(NULL, 4, 4, 8, 8, space, kCGImageAlphaPremultipliedLast) && !CGBitmapContextCreate(NULL, 4, 4, 8, 16, space, kCGImageAlphaNone));
  CHECK(!CGBitmapContextCreate(NULL, 4, 4, 8, 16, space, kCGImageAlphaLast) && !CGBitmapContextCreate(NULL, 0, 4, 8, 16, space, kCGImageAlphaPremultipliedLast));
  CHECK(!CGBitmapContextCreate(NULL, 4, 4, 8, 0, space, kCGImageAlphaOnly) && !CGBitmapContextCreate(NULL, 4, 4, 8, 0, NULL, kCGImageAlphaPremultipliedLast));

  CGColorSpaceRef gray = CGColorSpaceCreateDeviceGray();
  uint32_t infos[] = {kCGImageAlphaPremultipliedLast, kCGImageAlphaNoneSkipLast};
  const char *results[] = {"80804080 00000000", "80ffffff ffffffff"};
  for (int i = 0; i < 2; i++) {
    memset(data, i ? 0xff : 0, sizeof(data));
    context = CGBitmapContextCreate(data, 4, 1, 8, 8, gray, infos[i]);
    CHECK(CGBitmapContextGetBitsPerPixel(context) == 16);
    CGContextSetGrayFillColor(context, i ? 0.5 : 1, i ? 1 : 0.5);
    CGContextFillRect(context, CGRectMake(0, 0, 1, 1));
    CGContextSetGrayFillColor(context, i ? 1 : 0.5, 0.5);
    CGContextFillRect(context, CGRectMake(1, 0, 1, 1));
    CHECK(is_hex(data, 8, results[i]));
    CGContextRelease(context);
  }

  // A pixel that is only in part in a rectangle gets that part of the color
  const char *edges[] = {
    "3f7f7f3f 7fffff7f 3f7f7f3f 00000000", "ffffffff ffffffff ffffffff 00000000", "00000000 3f7f5f00 7fffbf00 7fffbf00",
    "ffffffff c08080c0 80000080 c08080c0", "5f7f7f1f bfffff3f 5f7f7f1f 00000000"
  };
  for (int i = 0; i < 5; i++) {
    unsigned char pixels[16] = {0};
    context = CGBitmapContextCreate(pixels, 4, 4, 8, 4, gray, kCGImageAlphaNone);
    CGContextSetGrayFillColor(context, 1, 1);
    if (i == 0) {
      CGContextFillRect(context, CGRectMake(0.5, 1.5, 3, 2));
    } else if (i == 1) {
      CGContextSetShouldAntialias(context, false);
      CGContextFillRect(context, CGRectMake(0.5, 1.5, 3, 2));
    } else if (i == 2) {
      CGContextScaleCTM(context, 0.5, 0.5);
      CGContextFillRect(context, CGRectMake(1, -1, 4.5, 6));
    } else if (i == 3) {
      CGContextFillRect(context, CGRectMake(0, 0, 4, 4));
      CGContextClearRect(context, CGRectMake(0.5, 0.5, 3, 2));
    } else {
      CGContextClipToRect(context, CGRectMake(0, 1.5, 3.5, 2));
      CGContextFillRect(context, CGRectMake(0.25, 0, 3.25, 4));
    }
    CHECK(is_hex(pixels, 16, edges[i]));
    CGContextRelease(context);
  }
  unsigned char turned[64] = {0};
  context = CGBitmapContextCreate(turned, 8, 8, 8, 8, gray, kCGImageAlphaNone);
  CGContextSetGrayFillColor(context, 1, 1);
  CGContextTranslateCTM(context, 4, 1);
  CGContextRotateCTM(context, M_PI_4);
  CGContextFillRect(context, CGRectMake(0, 0, 4, 4));
  CHECK(is_hex(turned, 64, "0000000000000000 0000003737000000 000037f0f0370000 0037f0fffff03700 0078ffffffff7800 000080ffff800000 0000008080000000 0000000000000000"));
  CGContextRelease(context);

  static const unsigned char steps[] = {0xff, 0xc0, 0x80, 0x40};
  CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, steps, 4, NULL);
  CGImageRef four = CGImageCreate(2, 2, 8, 8, 2, gray, kCGImageAlphaNone, provider, NULL, true, kCGRenderingIntentDefault);
  unsigned char pixels[18] = {0};
  context = CGBitmapContextCreate(pixels, 3, 3, 8, 6, gray, kCGImageAlphaPremultipliedLast);
  CGContextSetInterpolationQuality(context, kCGInterpolationNone);
  CGContextDrawImage(context, CGRectMake(0.5, 0.5, 2, 2), four);
  CHECK(is_hex(pixels, 18, "3f3f 5f7f 2f3f 3f7f 40ff 1f7f 1f3f 1f7f 0f3f"));
  CGContextRelease(context);
  CGImageRelease(four);
  CGDataProviderRelease(provider);

  memset(data, 0x80, sizeof(data));
  context = CGBitmapContextCreate(data, 2, 1, 8, 8, space, kCGImageAlphaPremultipliedLast);
  CGContextSetFillColorWithColor(context, NULL); // which is black
  CGContextFillRect(context, CGRectMake(0, 0, 1, 1));
  CHECK(is_hex(data, 8, "000000ff 80808080"));
  CGContextRelease(context);
  CGColorSpaceRelease(gray);

  context = NULL; // which is let through everywhere
  CGContextSaveGState(context);
  CGContextRestoreGState(context);
  CGContextScaleCTM(context, 2, 2);
  CGContextSetAlpha(context, 1);
  CGContextSetBlendMode(context, kCGBlendModeCopy);
  CGContextSetGrayFillColor(context, 1, 1);
  CGContextSetShouldAntialias(context, false);
  CGContextSetInterpolationQuality(context, kCGInterpolationHigh);
  CGContextClipToRect(context, CGRectMake(0, 0, 1, 1));
  CGContextFillRect(context, CGRectMake(0, 0, 1, 1));
  CGContextClearRect(context, CGRectMake(0, 0, 1, 1));
  CGContextDrawImage(context, CGRectMake(0, 0, 1, 1), NULL);
  CHECK(CGContextGetInterpolationQuality(context) == kCGInterpolationDefault && CGAffineTransformIsIdentity(CGContextGetCTM(context)));
  CGImageRelease(image);
  CGImageRelease(snapshot);
  CGColorSpaceRelease(space);
  return 0;
}

API int ui_constants() {
  @autoreleasepool {
    CHECK(UIWindowLevelNormal == 0 && UIWindowLevelStatusBar == 1000 && UIWindowLevelAlert == 2000 && UIBackgroundTaskInvalid == 0);
    CHECK(fabs(UIScrollViewDecelerationRateNormal - 0.998) < 1e-9 && fabs(UIScrollViewDecelerationRateFast - 0.99) < 1e-9);
    CHECK([UIFontTextStyleSubheadline isEqual:@"UICTFontTextStyleSubhead"] && [UIFontTextStyleBody isEqual:@"UICTFontTextStyleBody"] && [UIFontTextStyleTitle2 isEqual:@"UICTFontTextStyleTitle2"]);
    CHECK([NSForegroundColorAttributeName isEqual:@"NSColor"] && [UIFontFeatureTypeIdentifierKey isEqual:@"CTFeatureTypeIdentifier"]);
    CHECK([UIFontDescriptorFeatureSettingsAttribute isEqual:@"NSCTFontFeatureSettingsAttribute"] && [UIFontFeatureSelectorIdentifierKey isEqual:@"CTFeatureSelectorIdentifier"]);
    CHECK([UIAccessibilityVoiceOverStatusDidChangeNotification isEqual:@"UIAccessibilityVoiceOverTouchStatusChanged"]);
    CHECK([UIApplicationDidBecomeActiveNotification isEqual:@"UIApplicationDidBecomeActiveNotification"]);
  }
  return 0;
}

static bool is_text(id object, NSString *text) {
  if ([[object description] isEqual:text]) {
    return true;
  }
  fprintf(stderr, "%s, not %s\n", [object description].UTF8String, text.UTF8String);
  return false;
}

API int ui_colors() {
  @autoreleasepool {
    CHECK(is_text(UIColor.clearColor, @"UIExtendedGrayColorSpace 0 0") && is_text(UIColor.whiteColor, @"UIExtendedGrayColorSpace 1 1") && is_text(UIColor.blackColor, @"UIExtendedGrayColorSpace 0 1"));
    CHECK(is_text(UIColor.lightGrayColor, @"UIExtendedGrayColorSpace 0.666667 1") && is_text(UIColor.orangeColor, @"UIExtendedSRGBColorSpace 1 0.5 0 1"));
    CHECK(is_text([UIColor colorWithRed:0.1 green:0.2 blue:0.3 alpha:0.4], @"UIExtendedSRGBColorSpace 0.1 0.2 0.3 0.4") && is_text([UIColor colorWithRed:2 green:-1 blue:0 alpha:3], @"UIExtendedSRGBColorSpace 2 -1 0 1"));
    CHECK(is_text([UIColor colorWithHue:0.5 saturation:0.5 brightness:0.5 alpha:0.5], @"UIExtendedSRGBColorSpace 0.25 0.5 0.5 0.5") && is_text([UIColor colorWithHue:0 saturation:1 brightness:1 alpha:1], @"UIExtendedSRGBColorSpace 1 0 0 1"));
    CHECK(is_text([UIColor.redColor colorWithAlphaComponent:0.25], @"UIExtendedSRGBColorSpace 1 0 0 0.25") && is_text([UIColor colorWithCGColor:UIColor.redColor.CGColor], @"UIExtendedSRGBColorSpace 1 0 0 1"));
    CHECK(UIColor.redColor == UIColor.redColor && [UIColor.redColor isEqual:[UIColor colorWithRed:1 green:0 blue:0 alpha:1]] && ![UIColor.whiteColor isEqual:[UIColor colorWithRed:1 green:1 blue:1 alpha:1]]);
    CHECK([NSSet setWithArray:@[UIColor.redColor, [UIColor colorWithRed:1 green:0 blue:0 alpha:1]]].count == 1 && ![UIColor.redColor isEqual:@"red"]);
    CHECK(CGColorGetNumberOfComponents(UIColor.redColor.CGColor) == 4 && CGColorGetNumberOfComponents(UIColor.whiteColor.CGColor) == 2);

    CGFloat red = 9, green = 9, blue = 9, alpha = 9;
    CHECK([UIColor.whiteColor getRed:&red green:&green blue:&blue alpha:&alpha] && red == 1 && green == 1 && blue == 1 && alpha == 1);
    CHECK([UIColor.redColor getWhite:&red alpha:&alpha] && fabs(red - 0.509031) < 1e-5 && alpha == 1);
    CHECK([[UIColor colorWithRed:0.2 green:0.4 blue:0.8 alpha:0.5] getHue:&red saturation:&green brightness:&blue alpha:&alpha]);
    CHECK(fabs(red - 0.611111) < 1e-5 && fabs(green - 0.75) < 1e-9 && blue == 0.8 && alpha == 0.5);

    UIColor *dynamic = [UIColor colorWithDynamicProvider:^(UITraitCollection *traits) {
      return traits.userInterfaceStyle == UIUserInterfaceStyleDark ? UIColor.whiteColor : UIColor.blackColor;
    }];
    CHECK([dynamic resolvedColorWithTraitCollection:[UITraitCollection traitCollectionWithUserInterfaceStyle:UIUserInterfaceStyleDark]] == UIColor.whiteColor);
    CHECK([dynamic resolvedColorWithTraitCollection:[UITraitCollection traitCollectionWithUserInterfaceStyle:UIUserInterfaceStyleLight]] == UIColor.blackColor);
    CHECK(CGColorGetAlpha(dynamic.CGColor) == 1 && ![dynamic isEqual:UIColor.blackColor] && [[dynamic description] hasPrefix:@"<UIDynamicProviderColor: 0x"]);
  }
  return 0;
}

API int ui_traits() {
  @autoreleasepool {
    UITraitCollection *traits = [UITraitCollection new];
    CHECK(traits.displayScale == 0 && traits.userInterfaceStyle == UIUserInterfaceStyleUnspecified && traits.userInterfaceLevel == UIUserInterfaceLevelUnspecified);
    CHECK(traits.accessibilityContrast == UIAccessibilityContrastUnspecified && traits.userInterfaceIdiom == UIUserInterfaceIdiomUnspecified && traits.horizontalSizeClass == UIUserInterfaceSizeClassUnspecified);
    traits = [UITraitCollection traitCollectionWithTraitsFromCollections:@[[UITraitCollection traitCollectionWithDisplayScale:3],
      [UITraitCollection traitCollectionWithUserInterfaceStyle:UIUserInterfaceStyleDark], [UITraitCollection traitCollectionWithDisplayScale:1]]];
    CHECK(traits.displayScale == 1 && traits.userInterfaceStyle == UIUserInterfaceStyleDark && traits.userInterfaceLevel == UIUserInterfaceLevelUnspecified);
    traits = [UITraitCollection currentTraitCollection];
    CHECK(traits.displayScale == 2 && traits.userInterfaceLevel == UIUserInterfaceLevelBase && traits.accessibilityContrast == UIAccessibilityContrastNormal);
  }
  return 0;
}

API int ui_images() {
  @autoreleasepool {
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"unidbg_images"];
    NSFileManager *files = [NSFileManager defaultManager];
    [files createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *plain = [folder stringByAppendingPathComponent:@"a.png"], *twice = [folder stringByAppendingPathComponent:@"a@2x.png"];
    NSData *data = [NSData dataWithBytes:rgba_png length:sizeof(rgba_png)];
    [data writeToFile:plain atomically:YES];
    UIImage *image = [UIImage imageWithContentsOfFile:plain];
    CHECK(image.scale == 1 && CGSizeEqualToSize(image.size, CGSizeMake(3, 2)) && CGImageGetWidth(image.CGImage) == 3 && image.CGImage == image.CGImage);
    [data writeToFile:twice atomically:YES];
    for (NSString *path in @[plain, twice, [folder stringByAppendingPathComponent:@"a"]]) {
      image = [UIImage imageWithContentsOfFile:path];
      CHECK(image.scale == 2 && CGSizeEqualToSize(image.size, CGSizeMake(1.5, 1)));
    }
    CHECK([files removeItemAtPath:folder error:NULL] && ![UIImage imageWithContentsOfFile:plain] && ![[UIImage alloc] initWithContentsOfFile:plain]);
    NSString *nowhere = nil;
    CHECK(![UIImage imageNamed:@"nothing"] && ![UIImage imageWithContentsOfFile:nowhere] && ![UIImage imageWithData:[@"abc" dataUsingEncoding:NSUTF8StringEncoding]]);

    image = [UIImage imageWithData:data scale:2];
    CHECK(image.scale == 2 && CGSizeEqualToSize(image.size, CGSizeMake(1.5, 1)) && image.imageOrientation == UIImageOrientationUp);
    UIImage *turned = [UIImage imageWithCGImage:image.CGImage scale:1 orientation:UIImageOrientationRight];
    CHECK(CGSizeEqualToSize(turned.size, CGSizeMake(2, 3)) && turned.imageOrientation == UIImageOrientationRight && turned.CGImage == image.CGImage);
    UIImage *empty = [UIImage new];
    CGImageRef none = NULL;
    CHECK(CGSizeEqualToSize(empty.size, CGSizeZero) && empty.scale == 1 && !empty.CGImage && ![UIImage imageWithCGImage:none] && !UIImagePNGRepresentation(empty));

    UIImage *opaque = [UIImage imageWithData:[NSData dataWithBytes:rgb_png length:sizeof(rgb_png)]], *back = [UIImage imageWithData:UIImagePNGRepresentation(opaque)];
    CHECK(CGSizeEqualToSize(back.size, CGSizeMake(2, 2)) && draws(back.CGImage, 2, 2, kCGImageAlphaPremultipliedLast, CGRectMake(0, 0, 2, 2), 0, "ff0000ff 00ff00ff 0000ffff 0a141eff"));
    back = [UIImage imageWithData:UIImagePNGRepresentation(image)];
    CHECK(draws(back.CGImage, 3, 2, kCGImageAlphaPremultipliedLast, CGRectMake(0, 0, 3, 2), 0, "ff0000ff 00800080 00004040 0a141eff 9d4e27c8 00000000"));
  }
  return 0;
}

API int ui_contexts() {
  @autoreleasepool {
    CHECK(!UIGraphicsGetCurrentContext() && !UIGraphicsGetImageFromCurrentImageContext());
    UIGraphicsBeginImageContextWithOptions(CGSizeMake(2, 2), NO, 1);
    CGContextRef context = UIGraphicsGetCurrentContext();
    CHECK(CGAffineTransformEqualToTransform(CGContextGetCTM(context), CGAffineTransformMake(1, 0, 0, -1, 0, 2)) && CGBitmapContextGetBytesPerRow(context) == 32);
    CHECK(CGBitmapContextGetBitmapInfo(context) == (kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little));
    [UIColor.redColor setFill];
    UIRectFill(CGRectMake(0, 0, 2, 1)); // the upper row
    [[UIImage imageWithData:[NSData dataWithBytes:rgb_png length:sizeof(rgb_png)]] drawAtPoint:CGPointMake(1, 0)];
    UIImage *image = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    CHECK(!UIGraphicsGetCurrentContext() && image.scale == 1 && CGSizeEqualToSize(image.size, CGSizeMake(2, 2)));
    CHECK(draws(image.CGImage, 2, 2, kCGImageAlphaPremultipliedLast, CGRectMake(0, 0, 2, 2), 0, "ff0000ff ff0000ff 00000000 0000ffff"));

    UIGraphicsBeginImageContextWithOptions(CGSizeMake(2, 2), YES, 0);
    CHECK(CGBitmapContextGetWidth(UIGraphicsGetCurrentContext()) == 4 && CGBitmapContextGetAlphaInfo(UIGraphicsGetCurrentContext()) == kCGImageAlphaNoneSkipFirst);
    image = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    CHECK(image.scale == 2 && CGSizeEqualToSize(image.size, CGSizeMake(2, 2)));
  }
  return 0;
}

API int ui_geometry() {
  @autoreleasepool {
    CGRect rect = CGRectMake(1, 2.5, 3, 4);
    CHECK(is_text(NSStringFromCGRect(rect), @"{{1, 2.5}, {3, 4}}") && is_text(NSStringFromCGPoint(CGPointMake(1, 2)), @"{1, 2}") && is_text(NSStringFromCGSize(CGSizeMake(320, 568)), @"{320, 568}"));
    CHECK(is_text(NSStringFromUIEdgeInsets(UIEdgeInsetsMake(1, 2, 3, 4)), @"{1, 2, 3, 4}") && is_text(NSStringFromCGAffineTransform(CGAffineTransformIdentity), @"[1, 0, 0, 1, 0, 0]"));
    CHECK(is_text(NSStringFromCGSize(CGSizeMake(1, 2 / 3.0)), @"{1, 0.66666666666666663}"));
    CHECK(CGRectEqualToRect(CGRectFromString(@"{{1,2.5},{3,4}}"), rect) && CGRectEqualToRect(CGRectFromString(@"nothing"), CGRectZero) && CGSizeEqualToSize(CGSizeFromString(@"{3, 4}"), rect.size));
    CHECK(CGRectEqualToRect([NSValue valueWithCGRect:rect].CGRectValue, rect) && [[NSValue valueWithCGPoint:rect.origin] isEqual:[NSValue valueWithCGPoint:CGPointMake(1, 2.5)]]);
    NSIndexPath *path = [NSIndexPath indexPathForRow:3 inSection:1];
    CHECK(path.length == 2 && path.row == 3 && path.item == 3 && path.section == 1 && [path isEqual:[NSIndexPath indexPathForItem:3 inSection:1]]);
  }
  return 0;
}

#define PASTEBOARD @"com.github.unidbg.test"

API int ui_pasteboard() {
  @autoreleasepool {
    NSString *text = @"public.utf8-plain-text", *raw = @"com.github.unidbg.raw";
    NSData *data = [@"raw" dataUsingEncoding:NSUTF8StringEncoding];
    UIPasteboard *board = [UIPasteboard pasteboardWithName:PASTEBOARD create:YES];
    __block int changes = 0;
    id observer = [[NSNotificationCenter defaultCenter] addObserverForName:UIPasteboardChangedNotification object:board queue:nil usingBlock:^(NSNotification *note) {
      changes++;
    }];
    CHECK([UIPasteboardNameGeneral isEqual:@"com.apple.UIKit.pboard.general"] && [board.name isEqual:PASTEBOARD]);
    board.items = @[];
    CHECK(board.numberOfItems == 0 && !board.string && !board.URL && !board.image && !board.color && !board.hasStrings && [board.strings isEqual:@[]] && [board.pasteboardTypes isEqual:@[]]);

    NSInteger count = board.changeCount;
    board.string = @"hello";
    CHECK(board.changeCount != count && board.numberOfItems == 1 && [board.string isEqual:@"hello"] && [board.strings isEqual:@[@"hello"]] && [board.items isEqual:@[@{text: @"hello"}]]);
    CHECK([board.pasteboardTypes isEqual:@[text]] && board.hasStrings && !board.hasURLs && !board.hasImages && !board.hasColors && !board.URL);
    CHECK([[board dataForPasteboardType:text] isEqual:[@"hello" dataUsingEncoding:NSUTF8StringEncoding]] && [[board valueForPasteboardType:@"public.text"] isEqual:@"hello"]);
    CHECK([board containsPasteboardTypes:@[@"public.url", text]] && ![board containsPasteboardTypes:@[@"public.url"]]);
    board.strings = @[@"a", @"b"];
    CHECK(board.numberOfItems == 2 && [board.string isEqual:@"a"] && board.strings.count == 2);

    board.URL = [NSURL URLWithString:@"https://example.com/x"];
    CHECK([board.URL.absoluteString isEqual:@"https://example.com/x"] && [board.string isEqual:@"https://example.com/x"] && board.hasURLs && board.hasStrings && [board.pasteboardTypes isEqual:@[@"public.url"]]);
    board.string = @"https://example.com/y";
    CHECK(board.hasURLs && [board.URL.absoluteString isEqual:@"https://example.com/y"]);
    [board setData:data forPasteboardType:raw];
    CHECK([board.items isEqual:@[@{raw: data}]] && [[board valueForPasteboardType:raw] isEqual:data] && !board.string);
    board.items = @[@{text: @"one"}, @{raw: data}];
    [board addItems:@[@{text: @"three"}]];
    CHECK(board.numberOfItems == 3 && [board.strings isEqual:(@[@"one", @"three"])] && [[board pasteboardTypesForItemSet:nil] isEqual:(@[@[text], @[raw], @[text]])]);
    CHECK([[board itemSetWithPasteboardTypes:@[raw]] isEqual:[NSIndexSet indexSetWithIndex:1]]);
    board.color = UIColor.redColor;
    CHECK([board.color isEqual:UIColor.redColor] && board.hasColors && !board.hasStrings);
    board.image = [UIImage imageWithData:[NSData dataWithBytes:rgb_png length:sizeof(rgb_png)]];
    CHECK(board.hasImages && CGSizeEqualToSize(board.image.size, CGSizeMake(2, 2)));
    board.string = nil;
    CHECK(board.numberOfItems == 0 && !board.string && changes == 11);
    [[NSNotificationCenter defaultCenter] removeObserver:observer];

    UIPasteboard *unique = [UIPasteboard pasteboardWithUniqueName];
    CHECK(unique.name.length == 36);
    [UIPasteboard removePasteboardWithName:unique.name];
    [UIPasteboard removePasteboardWithName:PASTEBOARD];
#if !TARGET_OS_MACCATALYST
    CHECK(![UIPasteboard pasteboardWithName:PASTEBOARD create:NO] && [UIPasteboard generalPasteboard] == [UIPasteboard generalPasteboard] && !UIPasteboard.generalPasteboard.string);
#endif
  }
  return 0;
}

// What a Mac answers otherwise: the values of an iPhone 5s
API int ui_device() {
#if !TARGET_OS_MACCATALYST
  @autoreleasepool {
    UIDevice *device = [UIDevice currentDevice];
    CHECK(device.userInterfaceIdiom == UIUserInterfaceIdiomPhone && [device.model isEqual:@"iPhone"] && [device.localizedModel isEqual:@"iPhone"] && device.multitaskingSupported);
    CHECK(!device.generatesDeviceOrientationNotifications && device.orientation == UIDeviceOrientationPortrait && !device.proximityState);
    [device beginGeneratingDeviceOrientationNotifications];
    CHECK(device.generatesDeviceOrientationNotifications);
    [device endGeneratingDeviceOrientationNotifications];
    CHECK(!device.generatesDeviceOrientationNotifications);

    UIScreen *screen = [UIScreen mainScreen];
    CHECK(CGRectEqualToRect(screen.bounds, CGRectMake(0, 0, 320, 568)) && CGRectEqualToRect(screen.nativeBounds, CGRectMake(0, 0, 640, 1136)) && screen.scale == 2 && screen.nativeScale == 2);
    CHECK(CGSizeEqualToSize(screen.currentMode.size, CGSizeMake(640, 1136)) && screen.maximumFramesPerSecond == 60 && UIScreen.screens.count == 1 && !screen.mirroredScreen);
    CHECK(UITraitCollection.currentTraitCollection.userInterfaceIdiom == UIUserInterfaceIdiomPhone && UITraitCollection.currentTraitCollection.horizontalSizeClass == UIUserInterfaceSizeClassCompact);

    UIApplication *application = [UIApplication sharedApplication];
    UIBackgroundTaskIdentifier one = [application beginBackgroundTaskWithExpirationHandler:nil], other = [application beginBackgroundTaskWithName:@"x" expirationHandler:nil];
    CHECK(one != UIBackgroundTaskInvalid && other != UIBackgroundTaskInvalid && one != other && application.backgroundTimeRemaining == DBL_MAX);
    [application endBackgroundTask:one];
    [application endBackgroundTask:other];
    __block int opened = -1;
    [application openURL:[NSURL URLWithString:@"nothing://"] options:@{} completionHandler:^(BOOL success) {
      opened = success;
    }];
    CHECK(opened == -1);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
    CHECK(opened == 0);
  }
#endif
  return 0;
}
