#import <UIKit/UIKit.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <unistd.h>

#include "io_test.h"

// An app for FirmwareTest, which launches it with the UIKit of the firmware and calls the functions afterwards. They return 0, or the
// line of what was wrong.

@interface TableSource : NSObject <UITableViewDataSource>
@end

@implementation TableSource
- (NSInteger)tableView:(UITableView *)table numberOfRowsInSection:(NSInteger)section {
  return 3;
}
- (UITableViewCell *)tableView:(UITableView *)table cellForRowAtIndexPath:(NSIndexPath *)path {
  UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
  cell.textLabel.text = [NSString stringWithFormat:@"row %ld", (long) path.row];
  return cell;
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property(strong, nonatomic) UIWindow *window;
@property(strong, nonatomic) UIButton *button;
@property(strong, nonatomic) UITableView *table;
@property(strong, nonatomic) UITextField *field;
@property(strong, nonatomic) TableSource *source;
@end

static int steps, timers, queued, touches;

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application willFinishLaunchingWithOptions:(NSDictionary *)options {
  steps += application.applicationState == UIApplicationStateInactive && options.count == 0 ? 1 : 100;
  return YES;
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
  steps += steps == 1 ? 1 : 100;
  self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
  UIViewController *controller = [UIViewController new];
  controller.title = @"title";
  self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:controller];

  self.button = [UIButton buttonWithType:UIButtonTypeSystem];
  [self.button setTitle:@"button" forState:UIControlStateNormal];
  [self.button addTarget:self action:@selector(touch) forControlEvents:UIControlEventTouchUpInside];
  [self.button sizeToFit];
  [controller.view addSubview:self.button];
  self.field = [[UITextField alloc] initWithFrame:CGRectMake(0, 100, 300, 40)];
  [controller.view addSubview:self.field];
  self.source = [TableSource new];
  self.table = [[UITableView alloc] initWithFrame:CGRectMake(0, 200, 300, 300)];
  self.table.dataSource = self.source;
  [controller.view addSubview:self.table];

  [self.window makeKeyAndVisible];
  dispatch_async(dispatch_get_main_queue(), ^{
    queued++;
  });
  [NSTimer scheduledTimerWithTimeInterval:0.1 target:self selector:@selector(tick) userInfo:nil repeats:YES];
  return YES;
}

- (void)applicationDidBecomeActive:(UIApplication *)application {
  steps += steps == 2 && application.applicationState == UIApplicationStateActive ? 1 : 100;
}

- (void)touch {
  touches++;
}

- (void)tick {
  timers++;
}

@end

static AppDelegate *delegate(void) {
  return (AppDelegate *) UIApplication.sharedApplication.delegate;
}

API int launched() {
  CHECK(steps == 3);
  CHECK(UIApplication.sharedApplication.applicationState == UIApplicationStateActive);
  UIWindow *window = delegate().window;
  CHECK(window.isKeyWindow && CGRectEqualToRect(window.frame, CGRectMake(0, 0, 320, 568)));
  return 0;
}

API int views() {
  UILabel *label = [UILabel new];
  label.text = @"text 文字";
  [label sizeToFit];
  CHECK(label.frame.size.width > 40 && label.frame.size.height > 15);
  CHECK(delegate().button.frame.size.width > 30);
  [delegate().button sendActionsForControlEvents:UIControlEventTouchUpInside];
  CHECK(touches == 1);
  UITableView *table = delegate().table;
  [table layoutIfNeeded];
  CHECK(table.visibleCells.count == 3);
  CHECK([[table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:2 inSection:0]].textLabel.text isEqual:@"row 2"]);
  CHECK([delegate().field becomeFirstResponder]);
  [delegate().field insertText:@"typed"];
  CHECK([delegate().field.text isEqual:@"typed"]);
  UIGraphicsBeginImageContextWithOptions(CGSizeMake(320, 568), YES, 1);
  [delegate().window.layer renderInContext:UIGraphicsGetCurrentContext()];
  UIImage *image = UIGraphicsGetImageFromCurrentImageContext();
  UIGraphicsEndImageContext();
  CHECK(image.size.width == 320 && UIImagePNGRepresentation(image).length > 1000);
  return 0;
}

// The main queue goes on in a run loop of the caller, which is not that of the main function
API int main_queue() {
  __block int blocks = 0;
  int before = queued;
  CHECK(before == 1);
  dispatch_async(dispatch_get_main_queue(), ^{
    queued++;
  });
  CFAbsoluteTime end = CFAbsoluteTimeGetCurrent() + 5;
  while (queued == before && CFAbsoluteTimeGetCurrent() < end) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false); // may be busy with something else
  }
  CHECK(queued == before + 1);
  IMP method = imp_implementationWithBlock(^(id self, int count) {
    blocks += count;
  });
  CHECK(class_addMethod(AppDelegate.class, @selector(add:), method, "v@:i"));
  ((void (*)(id, SEL, int)) [delegate() methodForSelector:@selector(add:)])(delegate(), @selector(add:), 7);
  CHECK(blocks == 7);
  return 0;
}

API int ticks() {
  return timers;
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

// Has the main thread hold a lock for a while. A function that is called after that runs on it as well, but not before it is done
API int work() {
  dispatch_async(dispatch_get_main_queue(), ^{
    pthread_mutex_lock(&mutex);
    usleep(300000);
    pthread_mutex_unlock(&mutex);
    queued++;
  });
  return queued;
}

API int after_work() {
  CHECK(pthread_mutex_trylock(&mutex) == 0);
  pthread_mutex_unlock(&mutex);
  return 0;
}

int main(int argc, char *argv[]) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass(AppDelegate.class));
  }
}
