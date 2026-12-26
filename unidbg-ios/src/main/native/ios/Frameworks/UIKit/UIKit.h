#import "graphics.h"
#import "../frameworks.h"

typedef NSString *NSNotificationName;
const NSNotificationName UIAccessibilityVoiceOverStatusDidChangeNotification = @"UIAccessibilityVoiceOverTouchStatusChanged";
const NSNotificationName UIApplicationDidReceiveMemoryWarningNotification = @"UIApplicationDidReceiveMemoryWarningNotification";
const NSNotificationName UIApplicationDidEnterBackgroundNotification = @"UIApplicationDidEnterBackgroundNotification";
const NSNotificationName UIApplicationDidBecomeActiveNotification = @"UIApplicationDidBecomeActiveNotification";
const NSNotificationName UIApplicationWillEnterForegroundNotification = @"UIApplicationWillEnterForegroundNotification";
const NSNotificationName UIApplicationWillResignActiveNotification = @"UIApplicationWillResignActiveNotification";
const NSNotificationName UIApplicationWillTerminateNotification = @"UIApplicationWillTerminateNotification";
const NSNotificationName UIApplicationDidFinishLaunchingNotification = @"UIApplicationDidFinishLaunchingNotification";
const NSNotificationName UIApplicationDidChangeStatusBarOrientationNotification = @"UIApplicationDidChangeStatusBarOrientationNotification";
const NSNotificationName UIApplicationDidChangeStatusBarFrameNotification = @"UIApplicationDidChangeStatusBarFrameNotification";
const NSNotificationName UIApplicationSignificantTimeChangeNotification = @"UIApplicationSignificantTimeChangeNotification";
const NSNotificationName UIApplicationWillChangeStatusBarOrientationNotification = @"UIApplicationWillChangeStatusBarOrientationNotification";
const NSNotificationName UIApplicationWillChangeStatusBarFrameNotification = @"UIApplicationWillChangeStatusBarFrameNotification";
const NSNotificationName UIApplicationBackgroundRefreshStatusDidChangeNotification = @"UIApplicationBackgroundRefreshStatusDidChangeNotification";
const NSNotificationName UIApplicationProtectedDataWillBecomeUnavailable = @"UIApplicationProtectedDataWillBecomeUnavailable";
const NSNotificationName UIApplicationProtectedDataDidBecomeAvailable = @"UIApplicationProtectedDataDidBecomeAvailable";
const NSNotificationName UIApplicationUserDidTakeScreenshotNotification = @"UIApplicationUserDidTakeScreenshotNotification";
const NSNotificationName UIAccessibilityVoiceOverStatusChanged = @"UIAccessibilityVoiceOverTouchStatusChanged";
const NSNotificationName UIKeyboardWillShowNotification = @"UIKeyboardWillShowNotification";
const NSNotificationName UIKeyboardWillHideNotification = @"UIKeyboardWillHideNotification";
const NSNotificationName NSProcessInfoThermalStateDidChangeNotification = @"NSProcessInfoThermalStateDidChangeNotification";
const NSNotificationName NSProcessInfoPowerStateDidChangeNotification = @"NSProcessInfoPowerStateDidChangeNotification";
const NSNotificationName UIDeviceBatteryStateDidChangeNotification = @"UIDeviceBatteryStateDidChangeNotification";
const NSNotificationName UIAccessibilityDarkerSystemColorsStatusDidChangeNotification = @"UIAccessibilityDarkerSystemColorsStatusDidChangeNotification";
const NSNotificationName UIContentSizeCategoryDidChangeNotification = @"UIContentSizeCategoryDidChangeNotification";
const NSNotificationName UIDeviceBatteryLevelDidChangeNotification = @"UIDeviceBatteryLevelDidChangeNotification";
const NSNotificationName UIKeyboardWillChangeFrameNotification = @"UIKeyboardWillChangeFrameNotification";
const NSNotificationName UIKeyboardDidChangeFrameNotification = @"UIKeyboardDidChangeFrameNotification";
const NSNotificationName UIDeviceOrientationDidChangeNotification = @"UIDeviceOrientationDidChangeNotification";
const NSNotificationName UIKeyboardDidShowNotification = @"UIKeyboardDidShowNotification";

NSString *const NSExtensionHostDidEnterBackgroundNotification = @"NSExtensionHostDidEnterBackgroundNotification";
NSString *const NSExtensionHostDidBecomeActiveNotification = @"NSExtensionHostDidBecomeActiveNotification";

typedef NSString *UIApplicationLaunchOptionsKey;
const UIApplicationLaunchOptionsKey UIApplicationLaunchOptionsLocalNotificationKey = @"UIApplicationLaunchOptionsLocalNotificationKey";
const UIApplicationLaunchOptionsKey UIApplicationLaunchOptionsRemoteNotificationKey = @"UIApplicationLaunchOptionsRemoteNotificationKey";
const UIApplicationLaunchOptionsKey UIApplicationLaunchOptionsURLKey = @"UIApplicationLaunchOptionsURLKey";

typedef CGFloat UIScrollViewDecelerationRate;
const UIScrollViewDecelerationRate UIScrollViewDecelerationRateNormal = 0.998;
const UIScrollViewDecelerationRate UIScrollViewDecelerationRateFast = 0.99;

typedef CGFloat UIWindowLevel;
const UIWindowLevel UIWindowLevelNormal = 0.0;
const UIWindowLevel UIWindowLevelStatusBar = 1000;
const UIWindowLevel UIWindowLevelAlert = 2000;

typedef double NSTimeInterval;
const NSTimeInterval UIApplicationBackgroundFetchIntervalMinimum = 0.0;

typedef NSUInteger UIBackgroundTaskIdentifier;
const UIBackgroundTaskIdentifier UIBackgroundTaskInvalid = 0;

typedef NSString *UIFontTextStyle;
const UIFontTextStyle UIFontTextStyleSubheadline = @"UICTFontTextStyleSubhead";
const UIFontTextStyle UIFontTextStyleCaption1 = @"UICTFontTextStyleCaption1";
const UIFontTextStyle UIFontTextStyleBody = @"UICTFontTextStyleBody";
const UIFontTextStyle UIFontTextStyleFootnote = @"UICTFontTextStyleFootnote";
const UIFontTextStyle UIFontTextStyleTitle2 = @"UICTFontTextStyleTitle2";
const UIFontTextStyle UIFontTextStyleCallout = @"UICTFontTextStyleCallout";
const UIFontTextStyle UIFontTextStyleHeadline = @"UICTFontTextStyleHeadline";

typedef NSString *UIFontDescriptorFeatureKey;
const UIFontDescriptorFeatureKey UIFontFeatureTypeIdentifierKey = @"CTFeatureTypeIdentifier";
const UIFontDescriptorFeatureKey UIFontFeatureSelectorIdentifierKey = @"CTFeatureSelectorIdentifier";

typedef NSString *UIFontDescriptorAttributeName;
const UIFontDescriptorAttributeName UIFontDescriptorFeatureSettingsAttribute = @"NSCTFontFeatureSettingsAttribute";

typedef NSString *NSAttributedStringKey;
const NSAttributedStringKey NSForegroundColorAttributeName = @"NSColor";

typedef NSString *NSURLResourceKey;
const NSURLResourceKey NSURLVolumeAvailableCapacityForImportantUsageKey = @"NSURLVolumeAvailableCapacityForImportantUsageKey";

typedef enum UIApplicationState : NSInteger {
    UIApplicationStateActive,
    UIApplicationStateInactive,
    UIApplicationStateBackground
} UIApplicationState;

const UIEdgeInsets UIEdgeInsetsZero = { 0.0, 0.0, 0.0, 0.0 };

typedef enum UIViewAutoresizing : NSUInteger {
    UIViewAutoresizingNone
} UIViewAutoresizing;

@interface UIResponder : NSObject
@end

@interface UIScene : UIResponder
@end

@interface UIWindowScene : UIScene
@end

@interface UIGestureRecognizer : NSObject
@end

@interface CALayer : NSObject
@end

@interface UIView <UIAppearance> : UIResponder
@property(nonatomic) BOOL accessibilityViewIsModal;
@property(nonatomic, retain) UIColor *backgroundColor;
@property(nonatomic) CGRect frame;
@property(nonatomic, getter=isHidden) BOOL hidden;
@property(nonatomic, readonly) UIView *superview;
@property(nonatomic) UIViewAutoresizing autoresizingMask;
@property(nonatomic, readonly, strong) CALayer *layer;
+ (NSTimeInterval)inheritedAnimationDuration;
- (id)initWithFrame:(CGRect)rect;
- (void)setAccessibilityViewIsModal:(BOOL)flag;
- (void)setOverrideUserInterfaceStyle:(UIUserInterfaceStyle)style;
- (CGPoint)convertPoint:(CGPoint)point fromView:(UIView *)view;
- (void)setAlpha: (CGFloat) alpha;
- (void)setClipsToBounds: (BOOL)flag;
- (void)addGestureRecognizer:(UIGestureRecognizer *)gestureRecognizer;
- (void)setTintColor:(UIColor *)tintColor;
- (UIView *)snapshotViewAfterScreenUpdates:(BOOL)afterUpdates;
- (NSArray *)gestureRecognizers;
@end

@interface UINavigationItem : NSObject
@end

@protocol UIViewControllerTransitionCoordinator
@end

@interface UIViewController : UIResponder
@property(nonatomic, copy) NSString *title;
@property(nonatomic, strong) UIView *view;
@property(nonatomic, copy) NSString *nibName;
@property(nonatomic, strong) NSBundle *nibBundle;
@property(nonatomic, strong) UINavigationItem *navigationItem;
@property(nonatomic, readonly) id<UIViewControllerTransitionCoordinator> transitionCoordinator;
- (UIViewController *)initWithNibName:(NSString *)nibNameOrNil bundle:(NSBundle *)nibBundleOrNil;
- (void)setExtendedLayoutIncludesOpaqueBars: (BOOL)flag;
@end

@interface UIWindow : UIView
@property(nonatomic) UIWindowLevel windowLevel;
@property(nonatomic, strong) UIViewController *rootViewController;
@property(nonatomic, getter=isUserInteractionEnabled) BOOL userInteractionEnabled;
@property(nonatomic, retain) UIWindowScene *windowScene;
- (void)makeKeyAndVisible;
@end

typedef enum UIInterfaceOrientation : NSInteger {
    UIInterfaceOrientationUnknown,
    UIInterfaceOrientationPortrait,
} UIInterfaceOrientation;

typedef enum UIStatusBarStyle : NSInteger {
    UIStatusBarStyleDefault,
} UIStatusBarStyle;

typedef enum UIBackgroundRefreshStatus : NSInteger {
    UIBackgroundRefreshStatusRestricted,
    UIBackgroundRefreshStatusDenied,
    UIBackgroundRefreshStatusAvailable
} UIBackgroundRefreshStatus;

typedef enum UIUserInterfaceLayoutDirection : NSInteger {
    UIUserInterfaceLayoutDirectionLeftToRight,
    UIUserInterfaceLayoutDirectionRightToLeft
} UIUserInterfaceLayoutDirection;

@interface UIEvent : NSObject
@end

@interface UIApplication : NSObject

@property(nonatomic, getter=isStatusBarHidden) BOOL statusBarHidden;
@property(nonatomic) UIStatusBarStyle statusBarStyle;
@property(nonatomic, getter=isIgnoringInteractionEvents) BOOL ignoringInteractionEvents;
@property(nonatomic, getter=isIdleTimerDisabled) BOOL idleTimerDisabled;
@property(nonatomic, getter=isNetworkActivityIndicatorVisible) BOOL networkActivityIndicatorVisible;
@property(nonatomic, getter=isProtectedDataAvailable) BOOL protectedDataAvailable;
@property(nonatomic) NSInteger applicationIconBadgeNumber;
@property(nonatomic) UIBackgroundRefreshStatus backgroundRefreshStatus;
@property(nonatomic) UIUserInterfaceLayoutDirection userInterfaceLayoutDirection;
@property(nonatomic, retain) NSSet<UIScene *> *connectedScenes;

+ (UIApplication *)sharedApplication;

- (id)delegate;

- (UIApplicationState)applicationState;

- (UIInterfaceOrientation)statusBarOrientation;

- (CGRect)statusBarFrame;

- (void)setMinimumBackgroundFetchInterval:(NSTimeInterval)minimumBackgroundFetchInterval;

- (NSArray *)windows;

- (void)beginIgnoringInteractionEvents;

- (void)endIgnoringInteractionEvents;

- (void)registerForRemoteNotifications;

- (BOOL)sendAction:(SEL)action to:(id)target from:(id)sender forEvent:(UIEvent *)event;

- (UIBackgroundTaskIdentifier)beginBackgroundTaskWithName:(NSString *)taskName expirationHandler:(void (^)(void))handler;

- (UIBackgroundTaskIdentifier)beginBackgroundTaskWithExpirationHandler:(void (^)(void))handler;

- (void)endBackgroundTask:(UIBackgroundTaskIdentifier)task;

- (NSTimeInterval)backgroundTimeRemaining;

- (BOOL)canOpenURL:(NSURL *)url;

- (BOOL)openURL:(NSURL *)url;

- (void)openURL:(NSURL *)url options:(NSDictionary *)options completionHandler:(void (^)(BOOL success))completion;

@end

@protocol UIApplicationDelegate<NSObject>
- (UIWindow *)window;
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions;
@end

@interface MyUIApplicationDelegate <UIApplicationDelegate> : NSObject
- (id) m_appViewControllerMgr;
@end

typedef enum UIDeviceBatteryState : NSInteger {
  UIDeviceBatteryStateUnknown,
  UIDeviceBatteryStateUnplugged,
  UIDeviceBatteryStateCharging,
  UIDeviceBatteryStateFull
} UIDeviceBatteryState;

typedef enum UIDeviceOrientation : NSInteger {
    UIDeviceOrientationUnknown,
    UIDeviceOrientationPortrait,
    UIDeviceOrientationPortraitUpsideDown,
    UIDeviceOrientationLandscapeLeft,
    UIDeviceOrientationLandscapeRight,
    UIDeviceOrientationFaceUp,
    UIDeviceOrientationFaceDown
} UIDeviceOrientation;

@interface UIDevice : NSObject

@property(nonatomic, getter=isBatteryMonitoringEnabled) BOOL batteryMonitoringEnabled;
@property(nonatomic) UIUserInterfaceIdiom userInterfaceIdiom;
@property(nonatomic) float batteryLevel;
@property(nonatomic, getter=isProximityMonitoringEnabled) BOOL proximityMonitoringEnabled;

+ (UIDevice *)currentDevice;

- (NSString *)systemVersion;
- (NSString *)model;
- (NSString *)localizedModel;
- (NSUUID *)identifierForVendor;
- (NSString *)systemName;
- (NSString *)name;

- (UIDeviceBatteryState)batteryState;
- (UIDeviceOrientation)orientation;
- (BOOL)isGeneratingDeviceOrientationNotifications;
- (void)beginGeneratingDeviceOrientationNotifications;
- (void)endGeneratingDeviceOrientationNotifications;
- (BOOL)isMultitaskingSupported;
- (BOOL)proximityState;

@end

@interface NSURLSessionConfiguration (CFNetwork)
+ (NSURLSessionConfiguration *)defaultSessionConfiguration;
+ (NSURLSessionConfiguration *)ephemeralSessionConfiguration;
+ (NSURLSessionConfiguration *)backgroundSessionConfigurationWithIdentifier:(NSString *)identifier;
- (void) setShouldUseExtendedBackgroundIdleMode: (BOOL) flag;
@end

@interface NSIndexPath (UIKit)
@property(nonatomic, readonly) NSInteger section;
@property(nonatomic, readonly) NSInteger row;
@property(nonatomic, readonly) NSInteger item;
+ (NSIndexPath *)indexPathForRow:(NSInteger)row inSection:(NSInteger)section;
+ (NSIndexPath *)indexPathForItem:(NSInteger)item inSection:(NSInteger)section;
@end

@interface UIScreenMode : NSObject
@property(nonatomic, readonly) CGSize size;
@property(nonatomic, readonly) CGFloat pixelAspectRatio;
@end

@interface UIScreen : NSObject
@property(nonatomic, readonly, getter=isCaptured) BOOL captured;
@property(nonatomic) CGFloat brightness;
+ (UIScreen *)mainScreen;
+ (NSArray *)screens;
- (CGRect)bounds;
- (CGRect)nativeBounds;
- (CGRect)applicationFrame;
- (CGFloat)scale;
- (CGFloat)nativeScale;
- (NSInteger)maximumFramesPerSecond;
- (UIScreenMode *)currentMode;
- (UIScreenMode *)preferredMode;
- (NSArray *)availableModes;
- (UIScreen *)mirroredScreen;
- (UITraitCollection *)traitCollection;
@end


@interface UICollectionReusableView : UIView
@end

@interface UICollectionViewCell : UICollectionReusableView
@end

@interface UITableViewController : UIViewController
@end

@interface LSResourceProxy : NSObject
@end

@interface LSApplicationProxy : LSResourceProxy <NSSecureCoding>
@property(nonatomic, copy) NSString *identifier;
@end

BOOL UIAccessibilityDarkerSystemColorsEnabled();

@protocol UIAppearanceContainer
@end

@protocol UIAppearance
+ (id)appearanceWhenContainedInInstancesOfClasses:(NSArray<Class<UIAppearanceContainer>> *)containerTypes;
+ (id)appearance;
@end

@interface UIControl : UIView
@end

@interface UITextField : UIControl <UIAppearance>
@property(nonatomic, copy) NSDictionary<NSAttributedStringKey, id> *defaultTextAttributes;
@end

@interface UISearchTextField : UITextField
@end

@interface UISearchBar : UIView
@property(nonatomic, retain) UISearchTextField *searchTextField;
@end

@interface BRQuery : NSObject
@end

typedef NSInteger LAPolicy;

@interface LAContext : NSObject
- (BOOL) canEvaluatePolicy:(LAPolicy) policy
                     error:(NSError * *) error;
@end
