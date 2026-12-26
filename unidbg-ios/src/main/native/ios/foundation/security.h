#import <Foundation/Foundation.h>
#import <Security/Security.h>

#define ID(value) ((__bridge id) (value))

/** Gives an error of a status with what newer systems say to it. */
__attribute__((visibility("hidden"))) void security_fail(CFErrorRef *error, OSStatus status, NSString *format, ...) NS_FORMAT_FUNCTION(3, 4);
