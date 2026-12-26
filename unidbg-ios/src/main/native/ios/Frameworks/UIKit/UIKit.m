#import "UIKit.h"
#import "new_foundation.h"
#import <libkern/OSAtomic.h>
#import "../AdSupport/AdSupport.h"
#import "../CoreTelephony/CoreTelephony.h"

static id delegate = nil;
static NSString *systemName = @"iPhone OS";
static NSString *model = @"iPhone";
static NSString *name = @"iPhone5S";
static NSString *identifierForVendor = @"00000000-0000-0000-0000-000000000000";

int UIApplicationMain(int argc, char *argv[], NSString *principalClassName, NSString *delegateClassName) {
  if(delegateClassName) {
    Class delegateClass = NSClassFromString(delegateClassName);
    delegate = [[delegateClass alloc] init];
  }
  if(argc != 3 || strcmp(argv[1], "-args") != 0) {
    NSLog(@"UIApplicationMain argc=%d, delegate=%@", argc, delegate);
    return 0;
  }
  NSString *json = [[NSString alloc] initWithCString: argv[2] encoding: NSUTF8StringEncoding];
  NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding: NSUTF8StringEncoding] options:kNilOptions error:nil];
  if(is_debug()) {
    NSLog(@"UIApplicationMain argc=%d, argv=%p, principalClassName=%@, delegateClassName=%@, delegate=%@, dict=%@", argc, argv, principalClassName, delegateClassName, delegate, dict);
  }
  [json release];

  NSString *_systemName = dict[@"systemName"];
  if(_systemName) {
    systemName = [_systemName retain];
  }
  NSString *_model = dict[@"model"];
  if(_model) {
    model = [_model retain];
  }
  NSString *_name = dict[@"name"];
  if(_name) {
    name = [_name retain];
  }
  NSString *_identifierForVendor = dict[@"identifierForVendor"];
  if(_identifierForVendor) {
    identifierForVendor = [_identifierForVendor retain];
  }
  NSString *_advertisingIdentifier = dict[@"advertisingIdentifier"];
  if(_advertisingIdentifier) {
    ASIdentifierManager *asim = [ASIdentifierManager sharedManager];
    NSUUID *uuid = [NSUUID alloc];
    [uuid initWithUUIDString:_advertisingIdentifier];
    [asim setAdvertisingIdentifier: uuid];
  }
  NSString *_carrierName = dict[@"carrierName"];
  if(_carrierName) {
    CTTelephonyNetworkInfo *networkInfo = [CTTelephonyNetworkInfo new];
    CTCarrier *carrier = [networkInfo subscriberCellularProvider];
    [carrier setCarrierName: [_carrierName retain]];
  }

  NSUserDefaults *userDefault = [NSUserDefaults standardUserDefaults];
  [userDefault setBool: YES forKey: @"NSFileCoordinatorDoesNothing"];
  NSNumber *callFinishLaunchingWithOptions = dict[@"callFinishLaunchingWithOptions"];
  if(delegate && [callFinishLaunchingWithOptions boolValue]) {
    UIApplication *application;
    if(principalClassName) {
      Class principalClass = NSClassFromString(principalClassName);
      application = [[principalClass alloc] init];
    } else {
      application = [UIApplication sharedApplication];
    }
    NSDictionary *options = [NSDictionary dictionary];
    if(is_debug()) {
      NSLog(@"UIApplicationMain didFinishLaunchingWithOptions delegate=%@, application=%@", delegate, application);
    }
    [delegate application: application didFinishLaunchingWithOptions: options];
  }
  return 0;
}

@implementation UIScreenMode
- (CGSize)size {
    return [UIScreen mainScreen].nativeBounds.size;
}
- (CGFloat)pixelAspectRatio {
    return 1.0;
}
@end

@implementation UIScreen
+ (UIScreen *)mainScreen {
    static dispatch_once_t once;
    static id instance;
    dispatch_once(&once, ^{ instance = [[UIScreen alloc] init]; });
    return instance;
}
+ (NSArray *)screens {
    return @[[self mainScreen]];
}
- (id)init {
    if(self = [super init]) {
        self.brightness = 0.5;
    }
    return self;
}
- (CGRect)bounds {
    return SCREEN_BOUNDS;
}
- (CGRect)nativeBounds {
    return CGRectMake(0, 0, SCREEN_BOUNDS.size.width * SCREEN_SCALE, SCREEN_BOUNDS.size.height * SCREEN_SCALE);
}
- (CGRect)applicationFrame {
    return SCREEN_BOUNDS; // as the status bar is hidden
}
- (CGFloat)scale {
    return SCREEN_SCALE;
}
- (CGFloat)nativeScale {
    return SCREEN_SCALE;
}
- (NSInteger)maximumFramesPerSecond {
    return 60;
}
- (UIScreenMode *)currentMode {
    return self.availableModes[0];
}
- (UIScreenMode *)preferredMode {
    return self.availableModes[0];
}
- (NSArray *)availableModes {
    static dispatch_once_t once;
    static NSArray *modes;
    dispatch_once(&once, ^{ modes = [@[[[UIScreenMode new] autorelease]] retain]; });
    return modes;
}
- (UIScreen *)mirroredScreen {
    return nil;
}
- (UITraitCollection *)traitCollection {
    return [UITraitCollection currentTraitCollection];
}
@end

@implementation UITraitCollection
// Nothing is known of a new one but that it has none of the traits
- (id)init {
    if(self = [super init]) {
        _userInterfaceIdiom = UIUserInterfaceIdiomUnspecified;
        _userInterfaceLevel = UIUserInterfaceLevelUnspecified;
        _accessibilityContrast = UIAccessibilityContrastUnspecified;
    }
    return self;
}
#define WITH(type, field, name) \
+ (UITraitCollection *)traitCollectionWith##name:(type)value { \
    UITraitCollection *traits = [[UITraitCollection new] autorelease]; \
    traits->field = value; \
    return traits; \
}
WITH(UIUserInterfaceIdiom, _userInterfaceIdiom, UserInterfaceIdiom)
WITH(CGFloat, _displayScale, DisplayScale)
WITH(UIUserInterfaceSizeClass, _horizontalSizeClass, HorizontalSizeClass)
WITH(UIUserInterfaceSizeClass, _verticalSizeClass, VerticalSizeClass)
WITH(UIUserInterfaceStyle, _userInterfaceStyle, UserInterfaceStyle)
WITH(UIUserInterfaceLevel, _userInterfaceLevel, UserInterfaceLevel)
WITH(UIAccessibilityContrast, _accessibilityContrast, AccessibilityContrast)
// Those of an iPhone that is held upright
+ (UITraitCollection *)currentTraitCollection {
    UITraitCollection *traits = [[UITraitCollection new] autorelease];
    traits->_userInterfaceIdiom = UIUserInterfaceIdiomPhone;
    traits->_displayScale = SCREEN_SCALE;
    traits->_horizontalSizeClass = UIUserInterfaceSizeClassCompact;
    traits->_verticalSizeClass = UIUserInterfaceSizeClassRegular;
    traits->_userInterfaceStyle = UIUserInterfaceStyleLight;
    traits->_userInterfaceLevel = UIUserInterfaceLevelBase;
    traits->_accessibilityContrast = UIAccessibilityContrastNormal;
    return traits;
}
+ (UITraitCollection *)traitCollectionWithTraitsFromCollections:(NSArray<UITraitCollection *> *)collections {
    UITraitCollection *all = [[UITraitCollection new] autorelease];
    for(UITraitCollection *traits in collections) {
        #define TAKE(field, unspecified) if(traits->field != unspecified) all->field = traits->field
        TAKE(_userInterfaceIdiom, UIUserInterfaceIdiomUnspecified);
        TAKE(_displayScale, 0);
        TAKE(_horizontalSizeClass, UIUserInterfaceSizeClassUnspecified);
        TAKE(_verticalSizeClass, UIUserInterfaceSizeClassUnspecified);
        TAKE(_userInterfaceStyle, UIUserInterfaceStyleUnspecified);
        TAKE(_userInterfaceLevel, UIUserInterfaceLevelUnspecified);
        TAKE(_accessibilityContrast, UIAccessibilityContrastUnspecified);
    }
    return all;
}
@end

@implementation UIGestureRecognizer
@end

@implementation CALayer
@end

@implementation UIView
+ (NSTimeInterval)inheritedAnimationDuration {
  return 1.0;
}
+ (id)appearance {
  return nil;
}
- (id)initWithFrame:(CGRect)rect {
    if(self = [super init]) {
        self.frame = rect;
    }
    return self;
}
- (void)setAccessibilityViewIsModal:(BOOL)flag {
}
- (void)setOverrideUserInterfaceStyle:(UIUserInterfaceStyle)style {
}
- (void)addSubview:(UIView *)view {
}
- (CGPoint)convertPoint:(CGPoint)point fromView:(UIView *)view {
  return point;
}
- (void)setAlpha: (CGFloat) alpha {
}
- (void)setClipsToBounds: (BOOL)flag {
}
- (void)addGestureRecognizer:(UIGestureRecognizer *)gestureRecognizer {
}
- (void)setTintColor:(UIColor *)tintColor {
}
- (UIView *)snapshotViewAfterScreenUpdates:(BOOL)afterUpdates {
  return self;
}
- (NSArray *)gestureRecognizers {
  return [NSArray array];
}
@end

@implementation UIWindow
- (id)init {
    if(self = [super init]) {
        self.frame = SCREEN_BOUNDS;
    }
    return self;
}
- (void)makeKeyAndVisible {
}
@end

@implementation MyUIApplicationDelegate
- (UIWindow *)window {
    static dispatch_once_t once;
    static id instance;
    dispatch_once(&once, ^{ instance = [[UIWindow alloc] init]; });
    return instance;
}
- (id) m_appViewControllerMgr {
    return nil;
}
- (void) application:(UIApplication *) application didRegisterForRemoteNotificationsWithDeviceToken:(NSData *) deviceToken {
    NSLog(@"didRegisterForRemoteNotificationsWithDeviceToken: %@", deviceToken);
}
@end

@implementation UIEvent
@end

@implementation UIScene
@end

@implementation UIWindowScene
@end

static UIApplication *sharedApplication;

@implementation UIApplication

+ (UIApplication *)sharedApplication {
    if(sharedApplication) {
        return sharedApplication;
    }
    static dispatch_once_t once;
    static id instance;
    dispatch_once(&once, ^{ instance = [[self alloc] init]; });
    return instance;
}

- (id)init {
    if(self = [super init]) {
        self.statusBarHidden = YES;
        self.protectedDataAvailable = YES;
        self.backgroundRefreshStatus = UIBackgroundRefreshStatusRestricted;
        self.userInterfaceLayoutDirection = UIUserInterfaceLayoutDirectionLeftToRight;
        self.connectedScenes = nil;
    }
    sharedApplication = self;
    return self;
}

- (id)delegate {
    if(delegate) {
        return delegate;
    } else {
        return [[MyUIApplicationDelegate alloc] init];
    }
}

- (UIApplicationState)applicationState {
    return UIApplicationStateActive;
}

- (UIInterfaceOrientation)statusBarOrientation {
    return UIInterfaceOrientationPortrait;
}

- (CGRect)statusBarFrame {
    return CGRectZero;
}

- (void)setMinimumBackgroundFetchInterval:(NSTimeInterval)minimumBackgroundFetchInterval {
}

- (NSArray *)windows {
    return [NSArray array];
}

- (void)beginIgnoringInteractionEvents {
  self.ignoringInteractionEvents = true;
}

- (void)endIgnoringInteractionEvents {
  self.ignoringInteractionEvents = false;
}

- (void)registerForRemoteNotifications {
    NSLog(@"registerForRemoteNotifications delegate=%@", delegate);
}

- (BOOL)sendAction:(SEL)action to:(id)target from:(id)sender forEvent:(UIEvent *)event {
    return NO;
}

- (UIBackgroundTaskIdentifier)beginBackgroundTaskWithName:(NSString *)taskName expirationHandler:(void (^)(void))handler {
    static int32_t tasks;
    return OSAtomicIncrement32(&tasks); // never expires, as the application stays active
}

- (UIBackgroundTaskIdentifier)beginBackgroundTaskWithExpirationHandler:(void (^)(void))handler {
    return [self beginBackgroundTaskWithName:nil expirationHandler:handler];
}

- (void)endBackgroundTask:(UIBackgroundTaskIdentifier)task {
}

- (NSTimeInterval)backgroundTimeRemaining {
    return DBL_MAX;
}

- (BOOL)canOpenURL:(NSURL *)url {
    return NO;
}

- (BOOL)openURL:(NSURL *)url {
    return NO;
}

- (void)openURL:(NSURL *)url options:(NSDictionary *)options completionHandler:(void (^)(BOOL success))completion {
    if(completion) {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(NO); });
    }
}

@end

@implementation UIDevice {
    int32_t orientationNotifications; // how often they were begun
}

+ (UIDevice *)currentDevice {
    static dispatch_once_t once;
    static id instance;
    dispatch_once(&once, ^{ instance = [[UIDevice alloc] init]; });
    return instance;
}

- (id)init {
    if(self = [super init]) {
        self.batteryMonitoringEnabled = YES;
        self.userInterfaceIdiom = UIUserInterfaceIdiomPhone;
        self.batteryLevel = 1.0;
    }
    return self;
}

- (NSString *)systemVersion {
    return productVersion();
}
- (NSString *)model {
    return model;
}
- (NSString *)localizedModel {
    return model;
}
- (NSString *)systemName {
    return systemName;
}
- (NSUUID *)identifierForVendor {
    uintptr_t lr = (uintptr_t) __builtin_return_address(0);
    char buf[512];
    print_lr(buf, lr);
    NSUUID *uuid = [NSUUID alloc];
    [uuid initWithUUIDString:identifierForVendor];
    int debug = is_debug();
    if(debug) {
      NSLog(@"UIDevice.identifierForVendor uuid=%@, LR=%s", uuid, buf);
    }
    return uuid;
}
- (NSString *)name {
    return name;
}

- (UIDeviceBatteryState)batteryState {
    return UIDeviceBatteryStateUnplugged;
}

- (UIDeviceOrientation)orientation {
    return UIDeviceOrientationPortrait;
}

- (BOOL)isGeneratingDeviceOrientationNotifications {
    return orientationNotifications > 0;
}
- (void)beginGeneratingDeviceOrientationNotifications {
    OSAtomicIncrement32(&orientationNotifications);
}
- (void)endGeneratingDeviceOrientationNotifications {
    if(orientationNotifications > 0) {
        OSAtomicDecrement32(&orientationNotifications);
    }
}
- (BOOL)isMultitaskingSupported {
    return YES;
}
- (BOOL)proximityState {
    return NO;
}

@end

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
@implementation NSURLSessionConfiguration (CFNetwork)
+ (NSURLSessionConfiguration *)defaultSessionConfiguration {
  return [NSURLSessionConfiguration new];
}
+ (NSURLSessionConfiguration *)ephemeralSessionConfiguration {
  return [NSURLSessionConfiguration new];
}
+ (NSURLSessionConfiguration *)backgroundSessionConfigurationWithIdentifier:(NSString *)identifier {
  return [NSURLSessionConfiguration new];
}
- (void) setShouldUseExtendedBackgroundIdleMode: (BOOL) flag {
}
@end
#pragma clang diagnostic pop

@implementation NSIndexPath (UIKit)
+ (NSIndexPath *)indexPathForRow:(NSInteger)row inSection:(NSInteger)section {
  return [NSIndexPath indexPathWithIndexes:(NSUInteger[]) {section, row} length:2];
}
+ (NSIndexPath *)indexPathForItem:(NSInteger)item inSection:(NSInteger)section {
  return [self indexPathForRow:item inSection:section];
}
- (NSInteger)section {
  return [self indexAtPosition:0];
}
- (NSInteger)row {
  return [self indexAtPosition:1];
}
- (NSInteger)item {
  return [self indexAtPosition:1];
}
@end

@implementation UINavigationItem
@end

@implementation UIViewController
- (UIViewController *)initWithNibName:(NSString *)nibNameOrNil bundle:(NSBundle *)nibBundleOrNil {
    if(self = [super init]) {
        self.nibName = nibNameOrNil;
        self.nibBundle = nibBundleOrNil;
    }
    return self;
}
- (void)setExtendedLayoutIncludesOpaqueBars: (BOOL)flag {
}
- (UITraitCollection *)traitCollection {
  return [UITraitCollection currentTraitCollection];
}
- (void) viewWillAppear:(BOOL) animated {
}
@end

@implementation UIResponder
@end

@implementation UICollectionReusableView
@end

@implementation UICollectionViewCell
@end

@implementation UITableViewController
@end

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

BOOL UIAccessibilityDarkerSystemColorsEnabled() {
  return NO;
}

@implementation UISearchBar
- (id)init {
    if(self = [super init]) {
        self.searchTextField = [UISearchTextField new];
    }
    return self;
}
@end

@implementation UIControl
@end

@implementation UISearchTextField
@end

@implementation UITextField
+ (id)appearance {
  return nil;
}
+ (UITextField *)appearanceWhenContainedInInstancesOfClasses:(NSArray<Class<UIAppearanceContainer>> *)containerTypes {
    return [UITextField new];
}
- (id)init {
    if(self = [super init]) {
        self.defaultTextAttributes = [NSDictionary dictionary];
    }
    return self;
}
@end

@implementation BRQuery
@end

@implementation LAContext
- (BOOL) canEvaluatePolicy:(LAPolicy) policy
                     error:(NSError * *) error {
  return TRUE;
}
@end

__attribute__((constructor))
void init() {
  [UIDevice currentDevice];
}
