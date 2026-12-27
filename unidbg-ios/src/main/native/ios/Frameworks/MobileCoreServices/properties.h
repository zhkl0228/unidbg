#import <Foundation/Foundation.h>

/** Gives a property that CoreServicesInternal has itself. */
BOOL property(CFURLRef url, CFStringRef key, id __strong *value, CFErrorRef *error);

/** The keys of the properties that iOS 7.1 does not have. */
NSArray *newer_properties(void);

/** Finds out one of them. */
BOOL make_newer_value(CFURLRef url, NSString *key, id __strong *value, CFErrorRef *error);

/** Changes one of them, if it can be changed. */
BOOL set_newer_value(CFURLRef url, NSString *key, id value, CFErrorRef *error);
