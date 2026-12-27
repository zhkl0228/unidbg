#import <Foundation/Foundation.h>

/** The copying and archiving of a formatter whose settings are the properties of these names. */
#define SETTINGS(...) \
- (id)copyWithZone:(NSZone *)zone { \
  id copy = [[self class] new]; \
  for (NSString *name in @[__VA_ARGS__]) { \
    [copy setValue:[self valueForKey:name] forKey:name]; \
  } \
  return copy; \
} \
+ (BOOL)supportsSecureCoding { \
  return YES; \
} \
- (void)encodeWithCoder:(NSCoder *)coder { \
  [super encodeWithCoder:coder]; \
  for (NSString *name in @[__VA_ARGS__]) { \
    [coder encodeObject:[self valueForKey:name] forKey:[@"NS." stringByAppendingString:name]]; \
  } \
} \
- (instancetype)initWithCoder:(NSCoder *)coder { \
  self = [self init]; \
  NSSet *classes = [NSSet setWithObjects:NSNumber.class, NSString.class, NSDate.class, NSLocale.class, NSCalendar.class, NSTimeZone.class, NSFormatter.class, nil]; \
  for (NSString *name in @[__VA_ARGS__]) { \
    [self setValue:[coder decodeObjectOfClasses:classes forKey:[@"NS." stringByAppendingString:name]] forKey:name]; \
  } \
  return self; \
}
