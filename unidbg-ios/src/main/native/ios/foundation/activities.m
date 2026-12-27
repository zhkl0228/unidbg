#import <Foundation/Foundation.h>

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

// Classes that newer systems added for activities, extensions, files and resources. The values are those of iOS 27.2.

@implementation NSUserActivity {
  __weak id<NSUserActivityDelegate> delegate;
  BOOL current;
}
@synthesize userInfo = _userInfo, webpageURL = _webpageURL, needsSave = _needsSave, keywords = _keywords;

/** Where the delegate is told to save. */
static dispatch_queue_t saving() {
  static dispatch_queue_t queue;
  static dispatch_once_t once;
  dispatch_once(&once, ^{ queue = dispatch_queue_create("com.apple.useractivity", DISPATCH_QUEUE_SERIAL); });
  return queue;
}
static void check(id value) {
  static NSArray *classes;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    classes = @[NSString.class, NSNumber.class, NSArray.class, NSDictionary.class, NSSet.class, NSData.class, NSDate.class, NSURL.class, NSUUID.class, NSNull.class];
  });
  BOOL valid = NO;
  for (Class class in classes) {
    valid |= [value isKindOfClass:class];
  }
  if (!valid) {
    [NSException raise:NSInvalidArgumentException format:@"userInfo contained an invalid object type"];
  }
  if ([value isKindOfClass:NSDictionary.class]) {
    [value enumerateKeysAndObjectsUsingBlock:^(id key, id object, BOOL *stop) {
      check(key);
      check(object);
    }];
  } else if ([value isKindOfClass:NSArray.class] || [value isKindOfClass:NSSet.class]) {
    for (id object in value) {
      check(object);
    }
  }
}

- (instancetype)initWithType:(NSString *)activityType {
  self = [super init];
  if (!activityType.length) {
    activityType = [[NSBundle.mainBundle objectForInfoDictionaryKey:@"NSUserActivityTypes"] firstObject];
  }
  if (!activityType) {
    [NSException raise:NSInvalidArgumentException
                format:@"Caller did not provide an activityType, and this process does not have a NSUserActivityTypes in its Info.plist."];
  }
  _activityType = [activityType copy];
  _userInfo = @{};
  _needsSave = YES;
  _eligibleForHandoff = YES;
  return self;
}
- (instancetype)initWithActivityType:(NSString *)activityType {
  return [self initWithType:activityType];
}
- (instancetype)init {
  return [self initWithType:nil];
}
- (id<NSUserActivityDelegate>)delegate {
  return delegate;
}
- (void)setDelegate:(id<NSUserActivityDelegate>)value {
  delegate = value;
}

- (NSDictionary *)userInfo {
  @synchronized (self) {
    return _userInfo;
  }
}
- (void)setUserInfo:(NSDictionary *)userInfo {
  if (userInfo) {
    check(userInfo);
  }
  @synchronized (self) {
    _userInfo = [userInfo copy];
  }
}
- (void)addUserInfoEntriesFromDictionary:(NSDictionary *)otherDictionary {
  @synchronized (self) {
    NSMutableDictionary *all = [NSMutableDictionary dictionaryWithDictionary:_userInfo];
    [all addEntriesFromDictionary:otherDictionary];
    self.userInfo = all;
  }
}
- (NSURL *)webpageURL {
  @synchronized (self) {
    return _webpageURL;
  }
}
- (void)setWebpageURL:(NSURL *)webpageURL {
  if (webpageURL && ![@[@"http", @"https"] containsObject:webpageURL.scheme.lowercaseString ?: @""]) {
    [NSException raise:NSInvalidArgumentException format:@"NSUserActivity.webpageURL scheme \"%@\" is not allowed.", webpageURL.scheme];
  }
  @synchronized (self) {
    _webpageURL = [webpageURL copy];
  }
}

- (void)save {
  id<NSUserActivityDelegate> told = delegate;
  if (_needsSave && [told respondsToSelector:@selector(userActivityWillSave:)]) {
    [told userActivityWillSave:self];
  }
  _needsSave = NO;
}
- (BOOL)needsSave {
  return _needsSave;
}
- (void)setNeedsSave:(BOOL)needsSave {
  _needsSave = needsSave;
  if (needsSave && current) {
    dispatch_async(saving(), ^{ [self save]; });
  }
}
- (void)becomeCurrent {
  current = YES;
  dispatch_async(saving(), ^{ [self save]; });
}
- (void)resignCurrent {
  current = NO;
}
- (void)invalidate {
  current = NO;
}
/** There is no other device that goes on with the activity. */
- (void)getContinuationStreamsWithCompletionHandler:(void (^)(NSInputStream *, NSOutputStream *, NSError *))completionHandler {
  NSError *reason = [NSError errorWithDomain:NSPOSIXErrorDomain code:ENOTSUP userInfo:@{NSLocalizedDescriptionKey: @"Activity doesn't support streams"}];
  NSError *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFeatureUnsupportedError userInfo:@{NSUnderlyingErrorKey: reason}];
  dispatch_async(saving(), ^{ completionHandler(nil, nil, error); });
}
/** What was current is not kept anywhere, so that nothing is there to be deleted. */
+ (void)deleteSavedUserActivitiesWithPersistentIdentifiers:(NSArray *)persistentIdentifiers completionHandler:(void (^)(void))handler {
  dispatch_async(saving(), handler);
}
+ (void)deleteAllSavedUserActivitiesWithCompletionHandler:(void (^)(void))handler {
  dispatch_async(saving(), handler);
}
@end

/** The titles, texts and attachments of an item are in its dictionary, the attributed ones as RTF on a device and as an archive here. */
@implementation NSExtensionItem {
  NSMutableDictionary *values;
}
- (instancetype)init {
  self = [super init];
  values = [NSMutableDictionary new];
  return self;
}
- (NSDictionary *)userInfo {
  return [values copy];
}
- (void)setUserInfo:(NSDictionary *)userInfo {
  values = [NSMutableDictionary dictionaryWithDictionary:userInfo];
}
- (NSAttributedString *)textForKey:(NSString *)key {
  id value = values[key];
  return [value isKindOfClass:NSData.class] ? [NSKeyedUnarchiver unarchivedObjectOfClass:NSAttributedString.class fromData:value error:NULL] : value;
}
- (void)setText:(NSAttributedString *)text forKey:(NSString *)key {
  [values setValue:text ? [NSKeyedArchiver archivedDataWithRootObject:text requiringSecureCoding:YES error:NULL] : nil forKey:key];
}
- (NSAttributedString *)attributedTitle {
  return [self textForKey:NSExtensionItemAttributedTitleKey];
}
- (void)setAttributedTitle:(NSAttributedString *)attributedTitle {
  [self setText:attributedTitle forKey:NSExtensionItemAttributedTitleKey];
}
- (NSAttributedString *)attributedContentText {
  return [self textForKey:NSExtensionItemAttributedContentTextKey];
}
- (void)setAttributedContentText:(NSAttributedString *)attributedContentText {
  [self setText:attributedContentText forKey:NSExtensionItemAttributedContentTextKey];
}
- (NSArray *)attachments {
  return values[NSExtensionItemAttachmentsKey];
}
- (void)setAttachments:(NSArray *)attachments {
  [values setValue:[attachments copy] forKey:NSExtensionItemAttachmentsKey];
}
- (id)copyWithZone:(NSZone *)zone {
  NSExtensionItem *copy = [[self class] new];
  copy.userInfo = values;
  return copy;
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
/** An item provider cannot be archived, since it consists of blocks: the attachments are left out. */
- (void)encodeWithCoder:(NSCoder *)coder {
  NSMutableDictionary *plain = [values mutableCopy];
  [plain removeObjectForKey:NSExtensionItemAttachmentsKey];
  [coder encodeObject:plain forKey:@"userInfo"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  self = [self init];
  NSArray *classes = @[NSDictionary.class, NSArray.class, NSString.class, NSNumber.class, NSData.class, NSDate.class, NSURL.class];
  self.userInfo = [coder decodeObjectOfClasses:[NSSet setWithArray:classes] forKey:@"userInfo"];
  return self;
}
@end

/** The host of an extension makes the one that has items. */
@implementation NSExtensionContext
- (NSArray *)inputItems {
  return @[];
}
- (void)completeRequestReturningItems:(NSArray *)items completionHandler:(void (^)(BOOL))completionHandler {
  if (completionHandler) {
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ completionHandler(NO); });
  }
}
- (void)cancelRequestWithError:(NSError *)error {
}
- (void)openURL:(NSURL *)URL completionHandler:(void (^)(BOOL))completionHandler {
  if (completionHandler) {
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ completionHandler(NO); });
  }
}
@end

@implementation NSFileAccessIntent {
@public
  BOOL writing;
  NSUInteger options;
}
- (instancetype)initWithURL:(NSURL *)URL writing:(BOOL)forWriting options:(NSUInteger)value {
  self = [super init];
  _URL = [URL copy];
  writing = forWriting;
  options = value;
  return self;
}
+ (instancetype)readingIntentWithURL:(NSURL *)url options:(NSFileCoordinatorReadingOptions)options {
  return [[self alloc] initWithURL:url writing:NO options:options];
}
+ (instancetype)writingIntentWithURL:(NSURL *)url options:(NSFileCoordinatorWritingOptions)options {
  return [[self alloc] initWithURL:url writing:YES options:options];
}
@end

@implementation NSFileCoordinator (Newer)
/** Coordinates one after the other, each inside of the one before, and calls the block in the innermost one. */
- (void)coordinate:(NSArray<NSFileAccessIntent *> *)intents from:(NSUInteger)index error:(NSError *__strong *)error block:(void (^)(void))block {
  if (index == intents.count) {
    block();
    return;
  }
  NSFileAccessIntent *intent = intents[index];
  void (^next)(NSURL *) = ^(NSURL *url) { [self coordinate:intents from:index + 1 error:error block:block]; };
  NSError *own = nil;
  if (intent->writing) {
    [self coordinateWritingItemAtURL:intent.URL options:intent->options error:&own byAccessor:next];
  } else {
    [self coordinateReadingItemAtURL:intent.URL options:intent->options error:&own byAccessor:next];
  }
  if (own) {
    *error = own;
  }
}
- (void)coordinateAccessWithIntents:(NSArray<NSFileAccessIntent *> *)intents queue:(NSOperationQueue *)queue byAccessor:(void (^)(NSError *))accessor {
  dispatch_async(dispatch_get_global_queue(0, 0), ^{
    __block BOOL called = NO;
    NSError *error = nil;
    [self coordinate:intents from:0 error:&error block:^{
      called = YES;
      [queue addOperations:@[[NSBlockOperation blockOperationWithBlock:^{ accessor(nil); }]] waitUntilFinished:YES];
    }];
    if (!called) {
      [queue addOperationWithBlock:^{ accessor(error); }];
    }
  });
}
@end

/** An app that is loaded has no manifest of resources that the store would send later: that is what is said for each of them. */
@implementation NSBundleResourceRequest
- (instancetype)initWithTags:(NSSet<NSString *> *)tags {
  return [self initWithTags:tags bundle:NSBundle.mainBundle];
}
- (instancetype)initWithTags:(NSSet<NSString *> *)tags bundle:(NSBundle *)bundle {
  self = [super init];
  _tags = [tags copy];
  _bundle = bundle;
  _loadingPriority = 0.5;
  _progress = [NSProgress discreteProgressWithTotalUnitCount:1];
  return self;
}
- (void)beginAccessingResourcesWithCompletionHandler:(void (^)(NSError *))completionHandler {
  NSString *text = [@"No manifest found for bundle ID " stringByAppendingString:self.bundle.bundleIdentifier ?: @""];
  NSError *reason = [NSError errorWithDomain:@"_NSBundleResourceRequestErrorDomain" code:100 userInfo:@{NSLocalizedFailureReasonErrorKey: text}];
  NSError *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSBundleOnDemandResourceInvalidTagError userInfo:@{NSUnderlyingErrorKey: reason}];
  dispatch_async(dispatch_get_global_queue(0, 0), ^{ completionHandler(error); });
}
- (void)conditionallyBeginAccessingResourcesWithCompletionHandler:(void (^)(BOOL))completionHandler {
  dispatch_async(dispatch_get_global_queue(0, 0), ^{ completionHandler(NO); });
}
- (void)endAccessingResources {
}
@end

@implementation NSSecureUnarchiveFromDataTransformer
+ (void)load {
  @autoreleasepool {
    [NSValueTransformer setValueTransformer:[self new] forName:NSSecureUnarchiveFromDataTransformerName];
  }
}
+ (NSArray<Class> *)allowedTopLevelClasses {
  return @[NSArray.class, NSDictionary.class, NSSet.class, NSString.class, NSNumber.class, NSDate.class, NSData.class, NSURL.class, NSUUID.class, NSNull.class];
}
+ (BOOL)allowsReverseTransformation {
  return YES;
}
- (id)transformedValue:(id)value {
  if (!value) {
    return nil;
  }
  if (![value isKindOfClass:NSData.class]) {
    [NSException raise:NSInvalidArgumentException format:@"Cannot unarchive type from non-NSData object."];
  }
  NSError *error = nil;
  id object = [NSKeyedUnarchiver unarchivedObjectOfClasses:[NSSet setWithArray:[[self class] allowedTopLevelClasses]] fromData:value error:&error];
  if (error) {
    [NSException raise:NSInvalidUnarchiveOperationException format:@"%@", error.localizedDescription];
  }
  return object;
}
- (id)reverseTransformedValue:(id)value {
  if (!value) {
    return nil;
  }
  NSArray *classes = [[self class] allowedTopLevelClasses];
  BOOL allowed = NO;
  for (Class class in classes) {
    allowed |= [value isKindOfClass:class];
  }
  if (!allowed) {
    [NSException raise:NSInvalidArgumentException format:@"Object of class %@ is not among allowed top level class list %@", [value class], classes];
  }
  NSError *error = nil;
  NSData *data = [NSKeyedArchiver archivedDataWithRootObject:value requiringSecureCoding:YES error:&error];
  if (!data) {
    [NSException raise:NSInvalidArchiveOperationException format:@"%@", error.localizedDescription];
  }
  return data;
}
@end
