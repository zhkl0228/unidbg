#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import "certificates.h"

// Requests to the server of ConnectionTest: /text answers with a text, /echo with the body of the request, /redirect leads to
// /text, /cookie sets a cookie and tells which one it got, and all else is not there. Its certificate is of the root in
// certificates.h.

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)

static NSURL *url(BOOL secure, int port, NSString *path) {
  return [NSURL URLWithString:[NSString stringWithFormat:@"%@://127.0.0.1:%d%@", secure ? @"https" : @"http", port, path]];
}

static NSString *text_of(NSData *data) {
  return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSHTTPURLResponse *response;
static NSError *error;

// The body, nil when there was no answer
static NSString *send(NSURLRequest *request) {
  NSURLResponse *received = nil;
  NSError *failure = nil;
  NSData *data = [NSURLConnection sendSynchronousRequest:request returningResponse:&received error:&failure];
  response = (NSHTTPURLResponse *) received;
  error = failure;
  return data ? text_of(data) : nil;
}

static NSURLCredential *trust_root(NSURLAuthenticationChallenge *challenge) {
  SecTrustRef trust = challenge.protectionSpace.serverTrust;
  SecTrustResultType result = kSecTrustResultInvalid;
  if (![challenge.protectionSpace.authenticationMethod isEqual:NSURLAuthenticationMethodServerTrust] ||
      SecTrustEvaluate(trust, &result) != errSecSuccess || result != kSecTrustResultRecoverableTrustFailure) {
    return nil;
  }
  NSData *root = [[NSData alloc] initWithBase64EncodedString:@(certificates[0].base64) options:0];
  id anchor = CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef) root));
  SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef) @[anchor]);
  SecTrustEvaluate(trust, &result);
  return result == kSecTrustResultUnspecified ? [NSURLCredential credentialForTrust:trust] : nil;
}

API int connection_requests(int port) {
  @autoreleasepool {
    CHECK([send([NSURLRequest requestWithURL:url(NO, port, @"/text")]) isEqual:@"some text"] && response.statusCode == 200 && !error);
    CHECK([response.MIMEType isEqual:@"text/plain"] && [response.textEncodingName isEqual:@"utf-8"] && response.expectedContentLength == 9);
    CHECK([send([NSURLRequest requestWithURL:url(NO, port, @"/none")]) isEqual:@"nothing here"] && response.statusCode == 404 && !error);
    CHECK([send([NSURLRequest requestWithURL:url(NO, port, @"/redirect")]) isEqual:@"some text"] && [response.URL.path isEqual:@"/text"]);

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url(NO, port, @"/echo")];
    request.HTTPMethod = @"POST";
    NSMutableData *body = [NSMutableData dataWithLength:300000]; // more than fits into a socket at once
    memset(body.mutableBytes, 'x', body.length);
    request.HTTPBody = body;
    [request setValue:@"value" forHTTPHeaderField:@"X-Test"];
    CHECK([send(request) isEqual:text_of(body)] && [response.allHeaderFields[@"X-Method"] isEqual:@"POST"] && [response.allHeaderFields[@"X-Test"] isEqual:@"value"]);

    CHECK([send([NSURLRequest requestWithURL:url(NO, port, @"/cookie")]) isEqual:@"none"] && [send([NSURLRequest requestWithURL:url(NO, port, @"/cookie")]) isEqual:@"name=value"]);
    NSArray *cookies = [[NSHTTPCookieStorage sharedHTTPCookieStorage] cookiesForURL:url(NO, port, @"/")];
    CHECK(cookies.count == 1 && [[cookies[0] name] isEqual:@"name"] && [[cookies[0] value] isEqual:@"value"]);
    [[NSHTTPCookieStorage sharedHTTPCookieStorage] deleteCookie:cookies[0]];

    CHECK(!send([NSURLRequest requestWithURL:url(NO, 1, @"/")]) && [error.domain isEqual:NSURLErrorDomain] && error.code == NSURLErrorCannotConnectToHost);
    CHECK(!send([NSURLRequest requestWithURL:[NSURL URLWithString:@"http://none.invalid/"]]) && error.code == NSURLErrorCannotFindHost);
  }
  return 0;
}

@interface Client : NSObject <NSURLConnectionDataDelegate, NSURLSessionDataDelegate>
@property int challenges;
@property BOOL done;
@property (retain) NSMutableData *data;
@property (retain) NSError *error;
@end

@implementation Client
- (id)init {
  self = [super init];
  _data = [NSMutableData data];
  return self;
}
- (void)connection:(NSURLConnection *)connection willSendRequestForAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
  self.challenges++;
  NSURLCredential *credential = trust_root(challenge);
  if (credential) {
    [challenge.sender useCredential:credential forAuthenticationChallenge:challenge];
  } else {
    [challenge.sender cancelAuthenticationChallenge:challenge];
  }
}
- (void)connection:(NSURLConnection *)connection didReceiveData:(NSData *)data {
  [self.data appendData:data];
}
- (void)connectionDidFinishLoading:(NSURLConnection *)connection {
  self.done = YES;
}
- (void)connection:(NSURLConnection *)connection didFailWithError:(NSError *)error {
  self.error = error;
  self.done = YES;
}
- (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
 completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition disposition, NSURLCredential *credential))completionHandler {
  self.challenges++;
  NSURLCredential *credential = trust_root(challenge);
  completionHandler(credential ? NSURLSessionAuthChallengeUseCredential : NSURLSessionAuthChallengeCancelAuthenticationChallenge, credential);
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
  [self.data appendData:data];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
  self.error = error;
  self.done = YES;
}
- (void)URLSession:(NSURLSession *)session didBecomeInvalidWithError:(NSError *)error {
  self.done = YES;
}
- (BOOL)wait {
  NSDate *end = [NSDate dateWithTimeIntervalSinceNow:20];
  while (!self.done && end.timeIntervalSinceNow > 0) {
    [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
  }
  BOOL done = self.done;
  self.done = NO;
  return done;
}
@end

API int connection_secure(int port) {
  @autoreleasepool {
    CHECK(!send([NSURLRequest requestWithURL:url(YES, port, @"/text")]) && [error.domain isEqual:NSURLErrorDomain] && error.code == NSURLErrorServerCertificateUntrusted);

    Client *client = [Client new];
    [NSURLConnection connectionWithRequest:[NSURLRequest requestWithURL:url(YES, port, @"/text")] delegate:client];
    CHECK([client wait] && client.challenges == 1 && !client.error && [text_of(client.data) isEqual:@"some text"]);

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url(YES, port, @"/echo")];
    request.HTTPMethod = @"PUT";
    request.HTTPBody = [NSMutableData dataWithLength:100000];
    client = [Client new];
    [NSURLConnection connectionWithRequest:request delegate:client];
    CHECK([client wait] && !client.error && [client.data isEqual:request.HTTPBody]);
  }
  return 0;
}

API int connection_sessions(int port, int secure_port) {
  @autoreleasepool {
    __block NSString *text;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithURL:url(NO, port, @"/text") completionHandler:^(NSData *data, NSURLResponse *answer, NSError *failure) {
      text = failure ? failure.description : text_of(data);
      dispatch_semaphore_signal(done);
    }];
    CHECK(task.state == NSURLSessionTaskStateSuspended);
    [task resume];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC)) == 0 && [text isEqual:@"some text"] && task.countOfBytesReceived == 9);

    [[[NSURLSession sharedSession] downloadTaskWithURL:url(NO, port, @"/text") completionHandler:^(NSURL *file, NSURLResponse *answer, NSError *failure) {
      text = [@"file: " stringByAppendingString:[NSString stringWithContentsOfURL:file encoding:NSUTF8StringEncoding error:NULL]];
      dispatch_semaphore_signal(done);
    }] resume];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC)) == 0 && [text isEqual:@"file: some text"]);

    text = @"";
    [[[NSURLSession sharedSession] dataTaskWithURL:url(NO, 1, @"/refused") completionHandler:^(NSData *data, NSURLResponse *answer, NSError *failure) {
      text = data.length || answer || ![failure.domain isEqual:NSURLErrorDomain] ? nil : failure.localizedDescription;
      dispatch_semaphore_signal(done);
    }] resume];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC)) == 0 && [text isEqual:@"Could not connect to the server."]); // iOS 7 gives empty data with it

    Client *client = [Client new];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration ephemeralSessionConfiguration] delegate:client delegateQueue:[NSOperationQueue mainQueue]];
    [[session dataTaskWithURL:url(YES, secure_port, @"/text")] resume];
    CHECK([client wait] && client.challenges == 1 && !client.error && [text_of(client.data) isEqual:@"some text"]);
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url(YES, secure_port, @"/echo")];
    request.HTTPMethod = @"POST";
    client.data.length = 0;
    [[session uploadTaskWithRequest:request fromData:[@"upload" dataUsingEncoding:NSUTF8StringEncoding]] resume];
    CHECK([client wait] && !client.error && [text_of(client.data) isEqual:@"upload"]);
    [session finishTasksAndInvalidate];
    CHECK([client wait]);
  }
  return 0;
}
