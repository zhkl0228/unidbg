#import <CFNetwork/CFNetwork.h>
#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <objc/runtime.h>

// What a task of NSURLSession took: newer systems tell it when the task ends. The old one does not know when names were looked up, connections were made and
// requests were sent, so that these dates are missing, as they are for a connection that is used again.

@interface NSURLSessionTaskTransactionMetrics ()
@property (copy) NSURLRequest *request;
@property (nullable, copy) NSURLResponse *response;
@property (nullable, copy) NSDate *fetchStartDate, *responseStartDate, *responseEndDate;
@property (nullable, copy) NSString *networkProtocolName, *remoteAddress;
@property (nullable, copy) NSNumber *remotePort;
@property NSURLSessionTaskMetricsResourceFetchType resourceFetchType;
@property int64_t countOfRequestBodyBytesSent, countOfRequestBodyBytesBeforeEncoding, countOfResponseHeaderBytesReceived, countOfResponseBodyBytesReceived,
    countOfResponseBodyBytesAfterDecoding;
@end
@interface NSURLSessionTaskMetrics ()
@property (copy) NSArray<NSURLSessionTaskTransactionMetrics *> *transactionMetrics;
@property (copy) NSDateInterval *taskInterval;
@property NSUInteger redirectCount;
@end

@interface NSURLResponse (Private)
- (CFTypeRef)_CFURLResponse;
@end
extern CFHTTPMessageRef CFURLResponseGetHTTPResponse(CFTypeRef response);

@interface NSObject (PrivateSession)
- (NSURLSession *)session;
- (void)addDelegateBlock:(void (^)(void))block;
@end

@implementation NSURLSessionTaskTransactionMetrics
- (instancetype)initWithRequest:(NSURLRequest *)request {
  self = [super init];
  _request = [request copy];
  _fetchStartDate = [NSDate date];
  _resourceFetchType = NSURLSessionTaskMetricsResourceFetchTypeNetworkLoad;
  return self;
}
- (void)received:(NSURLResponse *)response {
  self.response = response;
  self.responseStartDate = [NSDate date];
  CFHTTPMessageRef message = [response isKindOfClass:NSHTTPURLResponse.class] ? CFURLResponseGetHTTPResponse([response _CFURLResponse]) : NULL;
  if (message) {
    self.networkProtocolName = ((NSString *) CFBridgingRelease(CFHTTPMessageCopyVersion(message))).lowercaseString;
    self.countOfResponseHeaderBytesReceived = ((NSData *) CFBridgingRelease(CFHTTPMessageCopySerializedMessage(message))).length;
  }
  CFDataRef (*copyAddress)(CFTypeRef) = dlsym(RTLD_DEFAULT, "CFURLResponseCopyPeerAddress");
  NSData *address = CFBridgingRelease(copyAddress([response _CFURLResponse]));
  char text[INET6_ADDRSTRLEN];
  const struct sockaddr *peer = address.bytes;
  if (peer && peer->sa_family == AF_INET) {
    const struct sockaddr_in *in = address.bytes;
    self.remoteAddress = @(inet_ntop(AF_INET, &in->sin_addr, text, sizeof(text)));
    self.remotePort = @(ntohs(in->sin_port));
  } else if (peer && peer->sa_family == AF_INET6) {
    const struct sockaddr_in6 *in6 = address.bytes;
    self.remoteAddress = @(inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof(text)));
    self.remotePort = @(ntohs(in6->sin6_port));
  }
}
- (void)finished {
  if (self.response) {
    self.responseEndDate = [NSDate date];
  }
}
@end

@implementation NSURLSessionTaskMetrics
@end

/** What is known of a task that runs. All of it is used on the queue of the session. */
@interface UniDbgTransactions : NSObject
@property NSDate *created;
@property NSMutableArray<NSURLSessionTaskTransactionMetrics *> *all;
@property BOOL told;
@end
@implementation UniDbgTransactions
@end

static UniDbgTransactions *transactions_of(id task) {
  static char key;
  UniDbgTransactions *transactions = objc_getAssociatedObject(task, &key);
  if (!transactions) {
    transactions = [UniDbgTransactions new];
    transactions.created = [NSDate date];
    transactions.all = [NSMutableArray array];
    objc_setAssociatedObject(task, &key, transactions, OBJC_ASSOCIATION_RETAIN);
  }
  return transactions;
}

/** Tells the delegate once, before it hears that a file was downloaded or that the task is complete. */
static void collected(NSURLSessionTask *task) {
  NSURLSession *session = ((NSObject *) task).session;
  id<NSURLSessionTaskDelegate> delegate = (id) session.delegate;
  UniDbgTransactions *transactions = transactions_of(task);
  if (transactions.told || ![delegate respondsToSelector:@selector(URLSession:task:didFinishCollectingMetrics:)]) {
    return;
  }
  transactions.told = YES;
  NSURLSessionTaskTransactionMetrics *last = transactions.all.lastObject;
  [last finished];
  last.countOfRequestBodyBytesSent = last.countOfRequestBodyBytesBeforeEncoding = task.countOfBytesSent;
  last.countOfResponseBodyBytesReceived = last.countOfResponseBodyBytesAfterDecoding = task.countOfBytesReceived;
  NSURLSessionTaskMetrics *metrics = [NSURLSessionTaskMetrics alloc];
  metrics.transactionMetrics = transactions.all;
  metrics.taskInterval = [[NSDateInterval alloc] initWithStartDate:transactions.created endDate:[NSDate date]];
  metrics.redirectCount = transactions.all.count ? transactions.all.count - 1 : 0;
  id private = session;
  [private addDelegateBlock:^{ [delegate URLSession:session task:task didFinishCollectingMetrics:metrics]; }];
}

static IMP exchange(Class class, SEL selector, id block) {
  return method_setImplementation(class_getInstanceMethod(class, selector), imp_implementationWithBlock(block));
}

/** Looks on while the old system handles a task. */
__attribute__((constructor)) static void observeTasks() {
  Class class = NSClassFromString(@"__NSCFLocalSessionTask");
  __block IMP create, resume, redirect, receive, finish, download;
  SEL creating = NSSelectorFromString(@"initWithSession:request:ident:bridge:");
  create = exchange(class, creating, ^id(id task, id session, NSURLRequest *request, NSUInteger identifier, id bridge) {
    task = ((id (*)(id, SEL, id, id, NSUInteger, id)) create)(task, creating, session, request, identifier, bridge);
    transactions_of(task);
    return task;
  });
  SEL resuming = NSSelectorFromString(@"_onqueue_connection_resume");
  resume = exchange(class, resuming, ^(NSURLSessionTask *task) {
    NSMutableArray *all = transactions_of(task).all;
    if (!all.count) {
      [all addObject:[[NSURLSessionTaskTransactionMetrics alloc] initWithRequest:task.originalRequest]];
    }
    ((void (*)(id, SEL)) resume)(task, resuming);
  });
  SEL redirecting = NSSelectorFromString(@"_onqueue_didReceiveResponse:redirectRequest:withCompletion:");
  redirect = exchange(class, redirecting, ^(NSURLSessionTask *task, NSURLResponse *response, NSURLRequest *request, void (^completion)(NSURLRequest *)) {
    ((void (*)(id, SEL, id, id, id)) redirect)(task, redirecting, response, request, ^(NSURLRequest *next) {
      if (response && next) {
        NSMutableArray<NSURLSessionTaskTransactionMetrics *> *all = transactions_of(task).all;
        [all.lastObject received:response];
        [all.lastObject finished];
        [all addObject:[[NSURLSessionTaskTransactionMetrics alloc] initWithRequest:next]];
      }
      completion(next);
    });
  });
  SEL receiving = NSSelectorFromString(@"_onqueue_didReceiveResponse:");
  receive = exchange(class, receiving, ^(NSURLSessionTask *task, NSURLResponse *response) {
    [transactions_of(task).all.lastObject received:response];
    ((void (*)(id, SEL, id)) receive)(task, receiving, response);
  });
  SEL finishing = NSSelectorFromString(@"_task_onqueue_didFinish");
  ptrdiff_t pending = ivar_getOffset(class_getInstanceVariable(class, "_pendingResponseDisposition"));
  finish = exchange(class, finishing, ^(NSURLSessionTask *task) {
    // It comes again when the delegate has said what to do with the response
    if (!*((BOOL *) (__bridge void *) task + pending)) {
      collected(task);
    }
    ((void (*)(id, SEL)) finish)(task, finishing);
  });
  SEL downloading = NSSelectorFromString(@"delegate_downloadTask:didFinishDownloadingToURL:");
  download = exchange(NSClassFromString(@"__NSCFURLSession"), downloading, ^(id session, NSURLSessionTask *task, NSURL *file) {
    collected(task);
    ((void (*)(id, SEL, id, id)) download)(session, downloading, task, file);
  });
}
