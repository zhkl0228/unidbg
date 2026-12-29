#import <Foundation/Foundation.h>
#include <crt_externs.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <sys/stat.h>

@interface Greeter : NSObject
@property(copy) NSString *name;
- (NSString *)greet;
@end

@implementation Greeter
- (NSString *)greet {
    return [NSString stringWithFormat:@"hello %@", self.name];
}
@end

__attribute__((constructor)) static void early(void) {
    printf("early argc=%d argv0=%s\n", *_NSGetArgc(), (*_NSGetArgv())[0]);
}

static void *thread(void *arg) {
    *(int *) arg += 41;
    return arg;
}

static void files(void) {
    NSString *path = @"/tmp/unidbg_macos_test.txt";
    NSError *error = nil;
    BOOL written = [@"written\n" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&error];
    printf("write %d %s\n", written, error.description.UTF8String);
    printf("read %s", [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil].UTF8String);
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
    struct stat st;
    printf("removed %d\n", stat(path.UTF8String, &st));
}

static void threads(void) {
    __block int sum = 0;
    dispatch_queue_t queue = dispatch_queue_create("queue", NULL);
    dispatch_apply(10, dispatch_get_global_queue(0, 0), ^(size_t i) {
        dispatch_sync(queue, ^{ sum += (int) i; });
    });
    printf("dispatch %d\n", sum);
    pthread_t t;
    int value = 1;
    pthread_create(&t, NULL, thread, &value);
    pthread_join(t, NULL);
    printf("thread %d\n", value);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        Greeter *greeter = [Greeter new];
        greeter.name = @"macOS";
        printf("objc %s\n", [greeter greet].UTF8String);
        NSDictionary *values = @{@"b": @[@1, @2.5, @"x"], @"a": @YES};
        NSData *json = [NSJSONSerialization dataWithJSONObject:values options:NSJSONWritingSortedKeys error:nil];
        printf("json %s\n", [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
        files();
        threads();

        NSProcessInfo *process = [NSProcessInfo processInfo];
        printf("version %s\n", process.operatingSystemVersionString.UTF8String);
        printf("arguments %s\n", [process.arguments componentsJoinedByString:@","].UTF8String);
        printf("default %s\n", [[NSUserDefaults standardUserDefaults] stringForKey:@"key"].UTF8String);
        printf("process %s %s\n", process.processName.UTF8String, [NSBundle mainBundle].bundlePath.UTF8String);
        char path[1024];
        uint32_t size = sizeof(path);
        _NSGetExecutablePath(path, &size);
        printf("path %s\n", path);

        NSDateFormatter *formatter = [NSDateFormatter new];
        formatter.dateFormat = @"yyyy-MM-dd HH:mm";
        formatter.timeZone = [NSTimeZone timeZoneWithName:@"UTC"];
        formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        printf("date %s\n", [formatter stringFromDate:[NSDate dateWithTimeIntervalSince1970:86400]].UTF8String);
        if (@available(macOS 14, *)) {
            printf("available\n");
        }
        printf("no end of the line");
    }
    return 3;
}
