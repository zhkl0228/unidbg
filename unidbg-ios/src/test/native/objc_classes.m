#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#include "io_test.h"

// The classes, categories and protocols of a library, for ObjcClassesTest. build_objc_classes.sh makes one for iOS 12, for iOS
// 13, since when they are in __DATA_CONST, and for iOS 17, where the lists of the methods are relative too. A function returns
// 0, or the line of what was wrong. "clang -fobjc-arc -dynamiclib -framework Foundation" builds this for macOS.

static int loaded;

@protocol Counting <NSObject>
- (int)count;
@optional
- (int)countAgain;
@end

@interface Counter : NSObject <Counting> {
  int value;
}
@property(nonatomic, copy) NSString *name;
+ (int)seven;
- (id)initWithValue:(int)first;
@end

@implementation Counter
+ (void)load {
  loaded++;
}
+ (int)seven {
  return 7;
}
- (id)initWithValue:(int)first {
  if ((self = [super init])) {
    value = first;
  }
  return self;
}
- (int)count {
  return ++value;
}
@end

@interface FastCounter : Counter
@end

@implementation FastCounter
- (int)count {
  return [super count] + 10;
}
@end

@interface NSString (Counting)
- (NSUInteger)twiceTheLength;
@end

@implementation NSString (Counting)
- (NSUInteger)twiceTheLength {
  return [self length] * 2;
}
@end

API int objc_messages() {
  @autoreleasepool {
    NSMutableArray *array = [NSMutableArray arrayWithObject:@"first"];
    [array addObject:@"second"];
    CHECK([array count] == 2);
    CHECK([[array componentsJoinedByString:@"-"] isEqualToString:@"first-second"]);
  }
  return 0;
}

// Which iOS 7.1 does not have, but the stand-in for UIKit
API int objc_newer_methods() {
  @autoreleasepool {
    CHECK([NSDate respondsToSelector:@selector(now)]);
    NSDate *now = [NSDate performSelector:@selector(now)];
    CHECK(fabs([now timeIntervalSinceNow]) < 5);
  }
  return 0;
}

API int objc_classes() {
  @autoreleasepool {
    CHECK(NSClassFromString(@"Counter") == [Counter class]);
    CHECK(objc_getClass("FastCounter") == [FastCounter class]);
    CHECK(class_getSuperclass([FastCounter class]) == [Counter class]);
    CHECK([Counter seven] == 7);
    Counter *counter = [[Counter alloc] initWithValue:3];
    CHECK([counter count] == 4 && [counter count] == 5);
    counter.name = @"named";
    CHECK([counter.name isEqualToString:@"named"]);
    Counter *fast = [[FastCounter alloc] initWithValue:3];
    CHECK([fast count] == 14);
    CHECK([fast isKindOfClass:[Counter class]] && ![counter isKindOfClass:[FastCounter class]]);
    CHECK([[Counter new] count] == 1);
  }
  return 0;
}

API int objc_methods() {
  unsigned int count;
  Method *methods = class_copyMethodList(objc_getClass("Counter"), &count);
  int found = 0;
  for (unsigned int i = 0; i < count; i++) {
    if (method_getName(methods[i]) == @selector(count)) {
      found++;
      CHECK(!strcmp(method_getTypeEncoding(methods[i]), "i16@0:8"));
    }
  }
  free(methods);
  CHECK(found == 1);
  CHECK(!class_respondsToSelector(objc_getClass("Counter"), @selector(countAgain)));
  return 0;
}

API int objc_categories() {
  @autoreleasepool {
    NSString *text = [NSString stringWithFormat:@"%d", 1234];
    CHECK([text twiceTheLength] == 8);
  }
  return 0;
}

API int objc_protocols() {
  @autoreleasepool {
    CHECK([Counter conformsToProtocol:@protocol(Counting)]);
    CHECK(![NSString conformsToProtocol:@protocol(Counting)]);
    CHECK(objc_getProtocol("Counting") != NULL);
    struct objc_method_description count = protocol_getMethodDescription(@protocol(Counting), @selector(count), YES, YES);
    CHECK(count.name == @selector(count));
    CHECK(protocol_getMethodDescription(@protocol(Counting), @selector(countAgain), NO, YES).name == @selector(countAgain));
  }
  return 0;
}

API int objc_load() {
  CHECK(loaded == 1);
  return 0;
}
