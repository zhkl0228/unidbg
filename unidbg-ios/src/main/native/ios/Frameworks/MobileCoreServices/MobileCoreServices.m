#import "MobileCoreServices.h"
#import <stdio.h>

void _LSRegisterFilePropertyProvider() {
  uintptr_t lr = 1;
  __asm__(
    "mov %[LR], lr\n"
    :[LR]"=r"(lr)
  );
  if(is_debug()) {
    char buf[512];
    print_lr(buf, lr);
    fprintf(stderr, "_LSRegisterFilePropertyProvider LR=%s\n", buf);
  }
}

@implementation LSResourceProxy
@end

@implementation LSApplicationProxy
+ (BOOL)supportsSecureCoding {
  return YES;
}
+ (id)applicationProxyForIdentifier:(NSString *)identifier {
  LSApplicationProxy *proxy = [LSApplicationProxy new];
  proxy.identifier = identifier;
  NSLog(@"LSApplicationProxy.applicationProxyForIdentifier: %@", identifier);
  return proxy;
}
- (NSDictionary *)groupContainers {
  NSString *shared = [NSString stringWithFormat: @"group.%@.shared", self.identifier];
  NSString *private = [NSString stringWithFormat: @"group.%@.private", self.identifier];
  NSString *SMB_shared = [NSString stringWithFormat: @"group.%@SMB.shared", self.identifier];

  id objects[] = {
    [NSString stringWithFormat: @"/groupContainers/%@", shared],
    [NSString stringWithFormat: @"/groupContainers/%@", private],
    [NSString stringWithFormat: @"/groupContainers/%@", SMB_shared]
  };
  id keys[] = { shared, private, SMB_shared };
  NSUInteger count = sizeof(objects) / sizeof(id);
  NSDictionary *dictionary = [NSDictionary dictionaryWithObjects:objects
                                                         forKeys:keys
                                                         count:count];
  return dictionary;
}
- (id)initWithCoder:(NSCoder *)coder; {
  return self;
}
- (void)encodeWithCoder:(NSCoder *)coder {
}
@end
