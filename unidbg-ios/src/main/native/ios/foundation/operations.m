#import <Foundation/Foundation.h>
#import <objc/runtime.h>

// What newer systems added to operations, progress, threads and undoing.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

#define QUALITY_OF_SERVICE \
- (NSQualityOfService)qualityOfService { \
  NSNumber *quality = objc_getAssociatedObject(self, @selector(qualityOfService)); \
  return quality ? (NSQualityOfService) quality.integerValue : NSQualityOfServiceDefault; \
} \
- (void)setQualityOfService:(NSQualityOfService)qualityOfService { \
  objc_setAssociatedObject(self, @selector(qualityOfService), @(qualityOfService), OBJC_ASSOCIATION_RETAIN); \
}

static id ivar(id object, const char *name) {
  return object_getIvar(object, class_getInstanceVariable([object class], name));
}

static void exchange(Class class, SEL old, SEL new) {
  method_exchangeImplementations(class_getInstanceMethod(class, old), class_getInstanceMethod(class, new));
}

@implementation NSThread (NewerQuality)
QUALITY_OF_SERVICE
@end

@implementation NSOperation (NewerOperation)
QUALITY_OF_SERVICE
- (NSString *)name {
  return objc_getAssociatedObject(self, @selector(name));
}
- (void)setName:(NSString *)name {
  objc_setAssociatedObject(self, @selector(name), name, OBJC_ASSOCIATION_COPY);
}
@end

/** Tells the progress of a queue that an operation is done. */
@interface UniDbgFinishedObserver : NSObject {
@public
  NSProgress *_progress;
}
@end

@implementation UniDbgFinishedObserver
- (void)dealloc {
  [_progress release];
  [super dealloc];
}
- (void)observeValueForKeyPath:(NSString *)keyPath ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
  if ([object isFinished]) {
    [object removeObserver:self forKeyPath:keyPath];
    @synchronized (_progress) {
      _progress.completedUnitCount++;
    }
    objc_setAssociatedObject(object, [UniDbgFinishedObserver class], nil, OBJC_ASSOCIATION_RETAIN);
  }
}
@end

@implementation NSOperationQueue (NewerQueue)
QUALITY_OF_SERVICE
+ (void)load {
  exchange(self, @selector(addOperation:), @selector(unidbg_addOperation:));
  exchange(self, @selector(addOperations:waitUntilFinished:), @selector(unidbg_addOperations:waitUntilFinished:));
}
- (dispatch_queue_t)underlyingQueue {
  return self == [NSOperationQueue mainQueue] ? dispatch_get_main_queue() : objc_getAssociatedObject(self, @selector(underlyingQueue));
}
/** The operations go to the queue that iOS 7.1 makes for itself: that is the one to change. */
- (void)setUnderlyingQueue:(dispatch_queue_t)queue {
  if (self.operationCount) {
    [NSException raise:NSInvalidArgumentException format:@"%@: operations are already in the queue", NSStringFromSelector(_cmd)];
  }
  id internal = ivar(self, "_private");
  Ivar place = class_getInstanceVariable([internal class], "__dispatchQueue");
  dispatch_queue_t old = object_getIvar(internal, place);
  objc_setAssociatedObject(self, @selector(underlyingQueue), queue, OBJC_ASSOCIATION_RETAIN);
  if (queue) {
    dispatch_retain(queue);
  } else {
    queue = dispatch_queue_create("NSOperationQueue", DISPATCH_QUEUE_CONCURRENT);
  }
  object_setIvar(internal, place, queue);
  if (old) {
    dispatch_release(old);
  }
}
- (NSProgress *)progress {
  @synchronized (self) {
    NSProgress *progress = objc_getAssociatedObject(self, @selector(progress));
    if (!progress) {
      progress = [NSProgress discreteProgressWithTotalUnitCount:0];
      objc_setAssociatedObject(self, @selector(progress), progress, OBJC_ASSOCIATION_RETAIN);
      for (NSOperation *operation in self.operations) {
        [self count:operation in:progress];
      }
    }
    return progress;
  }
}
- (void)count:(NSOperation *)operation in:(NSProgress *)progress {
  UniDbgFinishedObserver *observer = [[UniDbgFinishedObserver new] autorelease];
  observer->_progress = [progress retain];
  objc_setAssociatedObject(operation, [UniDbgFinishedObserver class], observer, OBJC_ASSOCIATION_RETAIN);
  [operation addObserver:observer forKeyPath:@"isFinished" options:0 context:NULL];
}
/** An operation waits for the last barrier before it, and counts for the progress. */
- (void)prepare:(NSOperation *)operation {
  NSOperation *barrier = objc_getAssociatedObject(self, @selector(addBarrierBlock:));
  if (barrier && !barrier.isFinished) {
    [operation addDependency:barrier];
  }
  NSProgress *progress = objc_getAssociatedObject(self, @selector(progress));
  if (progress) {
    [self count:operation in:progress];
  }
}
- (void)unidbg_addOperation:(NSOperation *)operation {
  @synchronized (self) {
    [self prepare:operation];
    [self unidbg_addOperation:operation];
  }
}
- (void)unidbg_addOperations:(NSArray<NSOperation *> *)operations waitUntilFinished:(BOOL)wait {
  @synchronized (self) {
    for (NSOperation *operation in operations) {
      [self prepare:operation];
    }
    [self unidbg_addOperations:operations waitUntilFinished:NO];
  }
  if (wait) {
    for (NSOperation *operation in operations) {
      [operation waitUntilFinished];
    }
  }
}
- (void)addBarrierBlock:(void (^)(void))block {
  NSOperation *barrier = [NSBlockOperation blockOperationWithBlock:block];
  @synchronized (self) {
    for (NSOperation *operation in self.operations) {
      [barrier addDependency:operation];
    }
    objc_setAssociatedObject(self, _cmd, barrier, OBJC_ASSOCIATION_RETAIN);
    [self unidbg_addOperation:barrier];
  }
}
@end

@interface NSProgress (Old)
- (void)_addChild:(NSProgress *)child toGroup:(id)group isPaused:(BOOL *)paused isCancelled:(BOOL *)cancelled;
- (id)_setValueForKeys:(NSSet * (^)(id values))keys settingBlock:(void (^)(id values))block;
@end

extern void *_CFGetTSD(uint32_t slot);
/** What becomeCurrentWithPendingUnitCount: leaves in the thread. */
#define CURRENT_PROGRESS 0x1b
struct current_progress {
  NSProgress *progress;
  id group;
};

/** iOS 7.1 only has these as the information for the user of a kind of progress. */
#define USER_INFO(type, getter, setter, key) \
- (type)getter { \
  return self.userInfo[key]; \
} \
- (void)setter:(type)value { \
  [self setUserInfoObject:value forKey:key]; \
}

@implementation NSProgress (NewerProgress)
USER_INFO(NSProgressFileOperationKind, fileOperationKind, setFileOperationKind, NSProgressFileOperationKindKey)
USER_INFO(NSURL *, fileURL, setFileURL, NSProgressFileURLKey)
USER_INFO(NSNumber *, estimatedTimeRemaining, setEstimatedTimeRemaining, NSProgressEstimatedTimeRemainingKey)
USER_INFO(NSNumber *, throughput, setThroughput, NSProgressThroughputKey)
USER_INFO(NSNumber *, fileTotalCount, setFileTotalCount, NSProgressFileTotalCountKey)
USER_INFO(NSNumber *, fileCompletedCount, setFileCompletedCount, NSProgressFileCompletedCountKey)
+ (NSProgress *)discreteProgressWithTotalUnitCount:(int64_t)count {
  NSProgress *progress = [[[self alloc] initWithParent:nil userInfo:nil] autorelease];
  progress.totalUnitCount = count;
  return progress;
}
+ (NSProgress *)progressWithTotalUnitCount:(int64_t)count parent:(NSProgress *)parent pendingUnitCount:(int64_t)portion {
  NSProgress *progress = [self discreteProgressWithTotalUnitCount:count];
  [parent addChild:progress withPendingUnitCount:portion];
  return progress;
}
/** As initWithParent:userInfo: does it for a new object. */
- (void)addChild:(NSProgress *)child withPendingUnitCount:(int64_t)count {
  if (ivar(child, "_group") || objc_getAssociatedObject(child, _cmd)) {
    [NSException raise:NSInvalidArgumentException format:@"*** -[NSProgress addChild:withPendingUnitCount:]: NSProgress %p was already the child of another progress", child];
  }
  objc_setAssociatedObject(child, _cmd, @YES, OBJC_ASSOCIATION_RETAIN); // it leaves its group when it is finished
  int64_t completed = child.completedUnitCount;
  if (completed) {
    child.completedUnitCount = 0;
  }
  [self becomeCurrentWithPendingUnitCount:count];
  BOOL paused = NO, cancelled = NO;
  [self _addChild:child toGroup:((struct current_progress *) _CFGetTSD(CURRENT_PROGRESS))->group isPaused:&paused isCancelled:&cancelled];
  [self resignCurrent];
  if (completed) {
    child.completedUnitCount = completed;
  }
  if (paused) {
    [child pause];
  }
  if (cancelled) {
    [child cancel];
  }
}
- (void)performAsCurrentWithPendingUnitCount:(int64_t)count usingBlock:(void (^)(void))work {
  [self becomeCurrentWithPendingUnitCount:count];
  @try {
    work();
  } @finally {
    [self resignCurrent];
  }
}
- (void (^)(void))resumingHandler {
  return objc_getAssociatedObject(self, @selector(resumingHandler));
}
- (void)setResumingHandler:(void (^)(void))handler {
  objc_setAssociatedObject(self, @selector(resumingHandler), handler, OBJC_ASSOCIATION_COPY);
}
- (void)resume {
  Ivar paused = class_getInstanceVariable(objc_getClass("NSProgressValues"), "_isPaused");
  [self _setValueForKeys:^(id values) {
    return [NSSet setWithObject:@"paused"];
  } settingBlock:^(id values) {
    *((BOOL *) values + ivar_getOffset(paused)) = NO;
  }];
  void (^handler)(void) = self.resumingHandler;
  if (handler) {
    dispatch_async(dispatch_get_global_queue(0, 0), handler);
  }
  for (id group in ivar(self, "_childrenGroups")) {
    [ivar(group, "_children") makeObjectsPerformSelector:_cmd];
  }
}
@end

@interface NSObject (UndoStack)
/** Of a stack: where its last group begins, which also has the name of the action. */
- (id)_beginMark;
/** Of what is in a stack. */
- (BOOL)isBeginMark;
- (BOOL)isEndMark;
@end

@implementation NSUndoManager (NewerUndo)
- (NSUInteger)undoCount {
  return [self groupsIn:ivar(self, "_undoStack")];
}
- (NSUInteger)redoCount {
  return [self groupsIn:ivar(self, "_redoStack")];
}
/** The closed groups that are in no other. The end of a group comes first. */
- (NSUInteger)groupsIn:(id)stack {
  NSUInteger count = 0;
  NSInteger depth = 0;
  for (id object = ivar(stack, "_head"); object; object = ivar(object, "next")) {
    if ([object isEndMark]) {
      depth++;
    } else if ([object isBeginMark] && depth && --depth == 0) {
      count++;
    }
  }
  return count;
}
- (void)setActionUserInfoValue:(id)info forKey:(NSUndoManagerUserInfoKey)key {
  id mark = [ivar(self, self.isUndoing ? "_redoStack" : "_undoStack") _beginMark];
  NSMutableDictionary *all = objc_getAssociatedObject(mark, @selector(setActionUserInfoValue:forKey:));
  if (!all) {
    all = [NSMutableDictionary dictionary];
    objc_setAssociatedObject(mark, @selector(setActionUserInfoValue:forKey:), all, OBJC_ASSOCIATION_RETAIN);
  }
  [all setValue:info forKey:key];
}
- (id)infoFor:(NSUndoManagerUserInfoKey)key in:(id)stack {
  return [objc_getAssociatedObject([stack _beginMark], @selector(setActionUserInfoValue:forKey:)) objectForKey:key];
}
- (id)undoActionUserInfoValueForKey:(NSUndoManagerUserInfoKey)key {
  return [self infoFor:key in:ivar(self, "_undoStack")];
}
- (id)redoActionUserInfoValueForKey:(NSUndoManagerUserInfoKey)key {
  return [self infoFor:key in:ivar(self, "_redoStack")];
}
@end
