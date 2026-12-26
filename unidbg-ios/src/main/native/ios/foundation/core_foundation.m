#import <Foundation/Foundation.h>

// What newer systems added to CoreFoundation, which that of iOS 7.1 does not have.

const NSURLResourceKey NSURLVolumeAvailableCapacityForImportantUsageKey = @"NSURLVolumeAvailableCapacityForImportantUsageKey";

// What the compiler makes of the literals @[...], @{...} of constants, with -fobjc-constant-literals. The layout of an array
// (__objc_arrayobj):
//   isa | count | id *objs
struct __NSConstantArray {
    Class isa;
    unsigned long count;
    const id *objs;
};

// The layout of a dictionary (__objc_dictobj):
//   isa | options | count | id *keys | id *objs
// keys[] is immediately followed by objs[], both sized `count`.
struct __NSConstantDictionary {
    Class isa;
    unsigned long options;
    unsigned long count;
    const id *keys;
    const id *objs;
};

@interface NSConstantArray : NSArray
@end

@interface NSConstantDictionary : NSDictionary
@end

@implementation NSConstantArray
- (NSUInteger)count {
    return ((struct __NSConstantArray *)self)->count;
}
- (id)objectAtIndex:(NSUInteger)index {
    struct __NSConstantArray *a = (struct __NSConstantArray *)self;
    if (index >= a->count) {
        [NSException raise:NSRangeException format:@"index %lu beyond bounds [0 .. %lu]", (unsigned long)index, a->count ? a->count - 1 : 0];
    }
    return (id)a->objs[index];
}
@end

@implementation NSConstantDictionary
- (NSUInteger)count {
    return (NSUInteger)((struct __NSConstantDictionary *)self)->count;
}
- (id)objectForKey:(id)aKey {
    struct __NSConstantDictionary *d = (struct __NSConstantDictionary *)self;
    for (unsigned long i = 0; i < d->count; i++) {
        id key = (id)d->keys[i];
        if (key == aKey || [key isEqual:aKey]) {
            return (id)d->objs[i];
        }
    }
    return nil;
}
- (NSEnumerator *)keyEnumerator {
    struct __NSConstantDictionary *d = (struct __NSConstantDictionary *)self;
    NSMutableArray *keys = [NSMutableArray arrayWithCapacity:(NSUInteger)d->count];
    for (unsigned long i = 0; i < d->count; i++) {
        [keys addObject:(id)d->keys[i]];
    }
    return [keys objectEnumerator];
}
@end

// What the compiler makes of @[] and @{}: the address of the object for iOS 14 and later, a pointer to it before
extern struct objc_class OBJC_CLASS_$_NSConstantArray, OBJC_CLASS_$_NSConstantDictionary;
const struct __NSConstantArray __NSArray0__struct = { (Class) &OBJC_CLASS_$_NSConstantArray, 0, NULL };
const struct __NSConstantDictionary __NSDictionary0__struct = { (Class) &OBJC_CLASS_$_NSConstantDictionary, 1, 0, NULL, NULL };
const void *const __NSArray0__ = &__NSArray0__struct;
const void *const __NSDictionary0__ = &__NSDictionary0__struct;
