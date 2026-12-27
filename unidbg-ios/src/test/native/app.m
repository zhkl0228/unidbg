#import <UIKit/UIKit.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/sysctl.h>

// For DarwinAppTest, which gives what is checked here. build_app.sh makes these of it, in the directory app:
// - App, the executable of an IPA (APP)
// - libapp.dylib
// - program (PROGRAM)
// The functions return 0 or the line of what was wrong.

#define CHECK(condition) if (!(condition)) return __LINE__

__attribute__((visibility("default"))) int app_mapped; // set before anything here runs
static volatile bool loaded, initialized, launched; // else the compiler runs the initializer itself

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation AppDelegate
+ (void)load {
  loaded = app_mapped == 1;
}
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
  launched = true;
  return YES;
}
@end

__attribute__((constructor)) static void initialize(void) {
  initialized = loaded && [NSProcessInfo.processInfo.operatingSystemVersionString containsString:@"16.6"];
}

static void *start(void *arg) {
  *(int *) arg = 1;
  return arg;
}

int app_environment(void) {
  CHECK(initialized);
  CHECK(!strcmp(getenv("APP_TEST"), "a=b"));
  CHECK([[NSString stringWithContentsOfFile:@"/private/var/app.txt" encoding:NSUTF8StringEncoding error:nil] isEqual:@"from Java"]);
  int started = 0;
  pthread_t thread;
  CHECK(!pthread_create(&thread, NULL, start, &started) && !pthread_join(thread, NULL) && started);
  __block int executed = 0;
  dispatch_group_t group = dispatch_group_create();
  dispatch_group_async(group, dispatch_get_global_queue(0, 0), ^{ executed = pthread_main_np() ? 1 : 2; });
  CHECK(!dispatch_group_wait(group, DISPATCH_TIME_FOREVER) && executed == 2);
  char machine[32];
  size_t size = sizeof(machine);
  CHECK(!sysctlbyname("hw.machine", machine, &size, NULL, 0) && !strcmp(machine, "iPhone14,5")); // which the handler of the test has
  return 0;
}

int app_file(const char *name) {
  CHECK(!strcmp(getprogname(), name));
  CHECK([NSHomeDirectory() isEqual:@"/var/mobile"]);
  return 0;
}

int app_bundle(void) {
  NSBundle *bundle = NSBundle.mainBundle;
  CHECK([bundle.bundleIdentifier isEqual:@"com.github.unidbg.app"]);
  NSString *data = [bundle pathForResource:@"data" ofType:@"txt"];
  CHECK([[NSString stringWithContentsOfFile:data encoding:NSUTF8StringEncoding error:nil] isEqual:@"of the app"]);
  CHECK([NSHomeDirectory() hasPrefix:@"/var/mobile/Containers/Data/Application/"]);
  return 0;
}

// What AbstractApp.call passes and gets
int64_t mixed(int a, int64_t b, bool c, const char *string, uint8_t *bytes, int length, const void *null) {
  int64_t sum = a + b + c + (int64_t) strlen(string) + (null == NULL);
  for (int i = 0; i < length; i++) {
    sum += bytes[i]++;
  }
  return sum;
}

double scale(double a, float b, int c) {
  return a * b + c;
}

float half(float value) {
  return value / 2;
}

const char *greeting(const char *name) {
  static char text[64];
  snprintf(text, sizeof(text), "Hello, %s", name);
  return name ? text : NULL;
}

void crash(void) {
  *(volatile int *) 8 = 1;
}

static void *end(void *arg) {
  exit(*(int *) arg);
}

/** Has another thread end the process, for which this one waits. */
int end_in_thread(int status) {
  pthread_t thread;
  pthread_create(&thread, NULL, end, &status);
  pthread_join(thread, NULL);
  return -2;
}

/** The methods that ObjcObject.invoke calls. */
@interface AppCalls : NSObject
@property int number;
@end

static int deallocated;

@implementation AppCalls
- (void)dealloc {
  deallocated++;
}
+ (int)deallocated {
  return deallocated;
}
+ (AppCalls *)make:(int)number {
  AppCalls *calls = [AppCalls new];
  calls.number = number;
  return calls;
}
+ (void)makeTemporary {
  __autoreleasing AppCalls *calls = [self make:1];
  calls.number = 2;
}
+ (NSString *)join:(NSString *)string with:(NSData *)data times:(NSUInteger)times {
  return [string stringByAppendingFormat:@" %@ %lu", [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding], (unsigned long) times];
}
+ (NSData *)data:(NSData *)data {
  return data;
}
+ (id)same:(id)object {
  return object;
}
+ (double)char:(char)c short:(short)s int:(int)i long:(long)l float:(float)f double:(double)d flag:(BOOL)b {
  return c + s + i + l + d + f + b;
}
+ (float)half:(float)value {
  return value / 2;
}
+ (BOOL)not:(BOOL)value {
  return !value;
}
+ (char)nextChar:(char)value {
  return value + 1;
}
+ (unsigned char)byte {
  return 200;
}
+ (short)nextShort:(short)value {
  return value + 1;
}
+ (unsigned short)unsignedShort {
  return 60000;
}
+ (unsigned)unsignedInt {
  return 4000000000;
}
+ (long)nextLong:(long)value {
  return value + 1;
}
+ (const char *)after:(const char *)string {
  return string ? strchr(string, ' ') + 1 : NULL;
}
+ (void)fill:(void *)buffer length:(NSUInteger)length {
  memset(buffer, 7, length);
}
+ (Class)classOf:(id)object {
  return [object class];
}
+ (NSString *)name:(SEL)selector of:(Class)aClass {
  return [NSStringFromClass(aClass) stringByAppendingFormat:@" %@", NSStringFromSelector(selector)];
}
+ (int)call:(int (^)(int))block with:(int)value {
  return block(value);
}
+ (CGRect)rectangle {
  return CGRectMake(1, 2, 3, 4);
}
+ (void)raise:(NSString *)reason {
  [NSException raise:NSInvalidArgumentException format:@"%@", reason];
}
@end

int app_launched(void) {
  CHECK(launched);
  CHECK([UIDevice.currentDevice.model isEqual:@"iPhone of the test"]);
  return 0;
}

#if defined(APP)
int main(int argc, char *argv[]) {
  return UIApplicationMain(argc, argv, nil, @"AppDelegate") + 7;
}
#elif defined(PROGRAM)
int main(int argc, char *argv[]) {
  if (argc == 2) {
    switch (argv[1][0]) {
      case 'e':
        exit(5);
      case 't':
        return end_in_thread(6);
      case 'c':
        crash();
    }
  }
  return argc * 10 + !strcmp(argv[0], "program") + !strcmp(argv[argc - 1], "a.txt");
}
#endif
