#import <Foundation/Foundation.h>
#include <netdb.h>

@interface Trust : NSObject <NSURLSessionDelegate>
@end

@implementation Trust

/* Trusts the root of the server, which the system does not know. */
- (void)URLSession:(NSURLSession *)session didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
        completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler {
    SecTrustRef trust = challenge.protectionSpace.serverTrust;
    CFErrorRef error = NULL;
    printf("trusted %d", SecTrustEvaluateWithError(trust, &error));
    printf(" %d", (int) CFErrorGetCode(error));
    NSArray *chain = CFBridgingRelease(SecTrustCopyCertificateChain(trust));
    SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef) @[chain.lastObject]);
    printf(", with the root %d\n", SecTrustEvaluateWithError(trust, NULL));
    completionHandler(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:trust]);
}

@end

static void get(NSURLSession *session, const char *url) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [[session dataTaskWithURL:[NSURL URLWithString:@(url)] completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        printf("status %d, %s, error %d\n", (int) ((NSHTTPURLResponse *) response).statusCode, [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding].UTF8String, (int) error.code);
        dispatch_semaphore_signal(done);
    }] resume];
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
}

/* Gets each of the URLs. */
int main(int argc, char **argv) {
    @autoreleasepool {
        struct addrinfo *addresses = NULL;
        int result = getaddrinfo("localhost", "80", NULL, &addresses);
        printf("getaddrinfo %d %d\n", result, addresses != NULL);
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration delegate:[Trust new] delegateQueue:nil];
        for (int i = 1; i < argc; i++) {
            get(session, argv[i]);
        }
        if (argc > 1) {
            get([NSURLSession sharedSession], argv[argc - 1]);
        }
    }
    return 0;
}
