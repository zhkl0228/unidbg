#import "../frameworks.h"
#import <Foundation/Foundation.h>

@interface LSResourceProxy : NSObject
@end

@interface LSApplicationProxy : LSResourceProxy <NSSecureCoding>
@property(nonatomic, copy) NSString *identifier;
@end
