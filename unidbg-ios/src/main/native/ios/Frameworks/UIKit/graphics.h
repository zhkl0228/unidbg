#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

// The screen of an iPhone 5s
#define SCREEN_SCALE 2.0
#define SCREEN_BOUNDS CGRectMake(0, 0, 320, 568)

typedef enum UIUserInterfaceIdiom : NSInteger {
    UIUserInterfaceIdiomUnspecified = -1,
    UIUserInterfaceIdiomPhone,
    UIUserInterfaceIdiomPad
} UIUserInterfaceIdiom;

typedef enum UIUserInterfaceStyle : NSInteger {
    UIUserInterfaceStyleUnspecified,
    UIUserInterfaceStyleLight,
    UIUserInterfaceStyleDark
} UIUserInterfaceStyle;

typedef enum UIUserInterfaceLevel : NSInteger {
    UIUserInterfaceLevelUnspecified = -1,
    UIUserInterfaceLevelBase,
    UIUserInterfaceLevelElevated
} UIUserInterfaceLevel;

typedef enum UIAccessibilityContrast : NSInteger {
    UIAccessibilityContrastUnspecified = -1,
    UIAccessibilityContrastNormal,
    UIAccessibilityContrastHigh
} UIAccessibilityContrast;

typedef enum UIUserInterfaceSizeClass : NSInteger {
    UIUserInterfaceSizeClassUnspecified,
    UIUserInterfaceSizeClassCompact,
    UIUserInterfaceSizeClassRegular
} UIUserInterfaceSizeClass;

@interface UITraitCollection : NSObject
@property(nonatomic, readonly) UIUserInterfaceIdiom userInterfaceIdiom;
@property(nonatomic, readonly) CGFloat displayScale;
@property(nonatomic, readonly) UIUserInterfaceSizeClass horizontalSizeClass;
@property(nonatomic, readonly) UIUserInterfaceSizeClass verticalSizeClass;
@property(nonatomic, readonly) UIUserInterfaceStyle userInterfaceStyle;
@property(nonatomic, readonly) UIUserInterfaceLevel userInterfaceLevel;
@property(nonatomic, readonly) UIAccessibilityContrast accessibilityContrast;
+ (UITraitCollection *)currentTraitCollection;
@end

@class UIColor;
typedef UIColor *(^DynamicProvider)(UITraitCollection *traits);

@interface UIColor : NSObject <NSCopying>
@property(nonatomic, readonly) CGColorRef CGColor;
+ (UIColor *)clearColor;
- (UIColor *)initWithCGColor:(CGColorRef)color;
- (UIColor *)initWithWhite:(CGFloat)white alpha:(CGFloat)alpha;
- (UIColor *)initWithRed:(CGFloat)red green:(CGFloat)green blue:(CGFloat)blue alpha:(CGFloat)alpha;
- (UIColor *)initWithDynamicProvider:(DynamicProvider)provider;
- (UIColor *)resolvedColorWithTraitCollection:(UITraitCollection *)traits;
@end

typedef enum UIImageOrientation : NSInteger {
    UIImageOrientationUp,
    UIImageOrientationDown,
    UIImageOrientationLeft,
    UIImageOrientationRight,
    UIImageOrientationUpMirrored,
    UIImageOrientationDownMirrored,
    UIImageOrientationLeftMirrored,
    UIImageOrientationRightMirrored
} UIImageOrientation;

typedef struct UIEdgeInsets {
    CGFloat top, left, bottom, right;  // specify amount to inset (positive) for each of the edges. values can be negative to 'outset'
} UIEdgeInsets;

@protocol UIAccessibilityIdentification
@property(nonatomic, copy) NSString *accessibilityIdentifier;
@end

@interface UIImage : NSObject <UIAccessibilityIdentification>
@property(nonatomic, readonly) CGImageRef CGImage;
@property(nonatomic, readonly) CGFloat scale;
@property(nonatomic, readonly) UIImageOrientation imageOrientation;
@property(nonatomic, readonly) CGSize size;
- (UIImage *)initWithCGImage:(CGImageRef)image scale:(CGFloat)scale orientation:(UIImageOrientation)orientation;
- (UIImage *)initWithData:(NSData *)data scale:(CGFloat)scale;
- (UIImage *)initWithContentsOfFile:(NSString *)path;
@end

@interface UIImageAsset : NSObject
@end

NSData *UIImagePNGRepresentation(UIImage *image);
