#import "Greeter.h"
@implementation Greeter
+ (NSString *)greet:(NSString *)name {
    NSBundle *bundle = [NSBundle bundleForClass:self];
    return [NSString stringWithFormat:[bundle localizedStringForKey:@"greeting" value:nil table:nil], name];
}
@end
