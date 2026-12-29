// What unidbg-ios/src/test/resources/frida/objc.js hooks, in one library with frida_target.c of the Android tests.
#import <Foundation/Foundation.h>

@interface FridaGreeter : NSObject
@end

@implementation FridaGreeter

+ (int)level {
  return 1;
}

- (NSString *)greet:(NSString *)name {
  return [@"Hello " stringByAppendingString:name];
}

@end

int get_level() {
  return [FridaGreeter level];
}

const char *greet(const char *name) {
  return strdup([[[FridaGreeter new] greet:@(name)] UTF8String]);
}
