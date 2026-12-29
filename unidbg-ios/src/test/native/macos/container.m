#import <Foundation/Foundation.h>
#include <sys/wait.h>

extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
extern int sandbox_container_path_for_pid(pid_t pid, char *buffer, size_t size);

/* Is built with and without the entitlement for the sandbox. */
int main(void) {
    @autoreleasepool {
        char container[1024] = "";
        sandbox_container_path_for_pid(getpid(), container, sizeof(container));
        printf("sandbox %d, container %d\n", sandbox_check(getpid(), NULL, 0), container[0] != 0 && strcmp(container, NSHomeDirectory().UTF8String) == 0);
        printf("environment %s, %d\n", getenv("APP_SANDBOX_CONTAINER_ID"), strcmp(getenv("HOME") ?: "", NSHomeDirectory().UTF8String));
        printf("home %d\n", [NSHomeDirectory() hasSuffix:@"/Library/Containers/com.github.unidbg.container/Data"]);
        printf("temporary %d\n", [NSTemporaryDirectory() hasPrefix:NSHomeDirectory()]);
        NSString *file = [NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"unidbg.txt"];
        BOOL written = [@"text" writeToFile:file atomically:YES encoding:NSUTF8StringEncoding error:nil];
        printf("cache %d %d\n", [file hasPrefix:NSHomeDirectory()], written);
        [[NSFileManager defaultManager] removeItemAtPath:file error:nil];
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            _exit(7);
        }
        int status = 0;
        waitpid(child, &status, 0);
        printf("child %d\n", WEXITSTATUS(status));
    }
    return 0;
}
