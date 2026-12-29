#import "Greeter.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        NSBundle *bundle = [NSBundle mainBundle];
        printf("%s %s\n", bundle.bundleIdentifier.UTF8String, [[bundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] UTF8String]);
        printf("%s\n", bundle.bundlePath.UTF8String);
        printf("%s\n", bundle.privateFrameworksPath.UTF8String);
        printf("%s\n", [NSBundle bundleForClass:[Greeter class]].bundleIdentifier.UTF8String);
        printf("%s\n", [Greeter greet:@"unidbg"].UTF8String);
        NSString *note = [bundle pathForResource:@"note" ofType:@"txt"];
        printf("%s\n", [NSString stringWithContentsOfFile:note encoding:NSUTF8StringEncoding error:nil].UTF8String);
        if (argc > 1) { /* the file of the app is not to change */
            [@(argv[1]) writeToFile:note atomically:NO encoding:NSUTF8StringEncoding error:nil];
            printf("%s\n", [NSString stringWithContentsOfFile:note encoding:NSUTF8StringEncoding error:nil].UTF8String);
        }
    }
    return 0;
}
