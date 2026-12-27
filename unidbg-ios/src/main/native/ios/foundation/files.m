#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <errno.h>
#include <unistd.h>

// What newer systems added to Foundation for files and URLs, besides what is in foundation.m.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
#pragma clang diagnostic ignored "-Wunguarded-availability"

/** Sets the error for that of the system call before. */
static void failed(NSError **error, NSInteger code) {
  if (error) {
    NSError *underlying = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
    *error = [NSError errorWithDomain:NSCocoaErrorDomain code:code userInfo:@{NSUnderlyingErrorKey: underlying}];
  }
}

@implementation NSFileHandle (Newer)
- (NSData *)readDataUpToLength:(NSUInteger)length error:(NSError **)error {
  NSMutableData *data = [NSMutableData data];
  char buffer[0x4000];
  while (data.length < length) {
    ssize_t count = read(self.fileDescriptor, buffer, MIN(sizeof(buffer), length - data.length));
    if (count == -1 && errno == EINTR) {
      continue;
    }
    if (count == -1) {
      failed(error, NSFileReadUnknownError);
      return nil;
    }
    if (count == 0) {
      break;
    }
    [data appendBytes:buffer length:(NSUInteger) count];
  }
  return data;
}
- (NSData *)readDataToEndOfFileAndReturnError:(NSError **)error {
  return [self readDataUpToLength:NSUIntegerMax error:error];
}
- (BOOL)writeData:(NSData *)data error:(NSError **)error {
  const char *bytes = data.bytes;
  for (NSUInteger written = 0; written < data.length;) {
    ssize_t count = write(self.fileDescriptor, bytes + written, data.length - written);
    if (count == -1 && errno == EINTR) {
      continue;
    }
    if (count == -1) {
      failed(error, NSFileWriteUnknownError);
      return NO;
    }
    written += (NSUInteger) count;
  }
  return YES;
}
- (BOOL)seek:(off_t)offset from:(int)whence returningOffset:(unsigned long long *)result error:(NSError **)error {
  off_t position = lseek(self.fileDescriptor, offset, whence);
  if (position == -1) {
    failed(error, NSFileReadUnknownError);
    return NO;
  }
  if (result) {
    *result = (unsigned long long) position;
  }
  return YES;
}
- (BOOL)getOffset:(unsigned long long *)offset error:(NSError **)error {
  return [self seek:0 from:SEEK_CUR returningOffset:offset error:error];
}
- (BOOL)seekToEndReturningOffset:(unsigned long long *)offset error:(NSError **)error {
  return [self seek:0 from:SEEK_END returningOffset:offset error:error];
}
- (BOOL)seekToOffset:(unsigned long long)offset error:(NSError **)error {
  return [self seek:(off_t) offset from:SEEK_SET returningOffset:NULL error:error];
}
- (BOOL)truncateAtOffset:(unsigned long long)offset error:(NSError **)error {
  if (ftruncate(self.fileDescriptor, (off_t) offset) == -1) {
    failed(error, NSFileWriteUnknownError);
    return NO;
  }
  return [self seekToOffset:offset error:error];
}
- (BOOL)synchronizeAndReturnError:(NSError **)error {
  if (fsync(self.fileDescriptor) == -1) {
    failed(error, NSFileWriteUnknownError);
    return NO;
  }
  return YES;
}
- (BOOL)closeAndReturnError:(NSError **)error {
  [self closeFile];
  return YES;
}
@end

@implementation NSURL (Newer)
- (instancetype)initFileURLWithPath:(NSString *)path isDirectory:(BOOL)isDirectory relativeToURL:(NSURL *)base {
  if (!base) {
    return [self initFileURLWithPath:path isDirectory:isDirectory];
  }
  [self release];
  return (id) CFURLCreateWithFileSystemPathRelativeToBase(NULL, (CFStringRef) path, kCFURLPOSIXPathStyle, isDirectory, (CFURLRef) base);
}
- (instancetype)initFileURLWithPath:(NSString *)path relativeToURL:(NSURL *)base {
  if (!base) {
    return [self initFileURLWithPath:path];
  }
  NSString *absolute = path.isAbsolutePath ? path : [base.path stringByAppendingPathComponent:path];
  BOOL isDirectory = [path hasSuffix:@"/"];
  if (!isDirectory) {
    [[[NSFileManager new] autorelease] fileExistsAtPath:absolute isDirectory:&isDirectory];
  }
  return [self initFileURLWithPath:path isDirectory:isDirectory relativeToURL:base];
}
+ (NSURL *)fileURLWithPath:(NSString *)path isDirectory:(BOOL)isDirectory relativeToURL:(NSURL *)base {
  return [[[self alloc] initFileURLWithPath:path isDirectory:isDirectory relativeToURL:base] autorelease];
}
+ (NSURL *)fileURLWithPath:(NSString *)path relativeToURL:(NSURL *)base {
  return [[[self alloc] initFileURLWithPath:path relativeToURL:base] autorelease];
}
- (instancetype)initWithDataRepresentation:(NSData *)data relativeToURL:(NSURL *)base {
  [self release];
  return (id) CFURLCreateWithBytes(NULL, data.bytes, (CFIndex) data.length, kCFStringEncodingUTF8, (CFURLRef) base);
}
- (instancetype)initAbsoluteURLWithDataRepresentation:(NSData *)data relativeToURL:(NSURL *)base {
  [self release];
  return (id) CFURLCreateAbsoluteURLWithBytes(NULL, data.bytes, (CFIndex) data.length, kCFStringEncodingUTF8, (CFURLRef) base, true);
}
+ (NSURL *)URLWithDataRepresentation:(NSData *)data relativeToURL:(NSURL *)base {
  return [[[self alloc] initWithDataRepresentation:data relativeToURL:base] autorelease];
}
+ (NSURL *)absoluteURLWithDataRepresentation:(NSData *)data relativeToURL:(NSURL *)base {
  return [[[self alloc] initAbsoluteURLWithDataRepresentation:data relativeToURL:base] autorelease];
}
- (NSData *)dataRepresentation {
  return [(NSData *) CFURLCreateData(NULL, (CFURLRef) self, kCFStringEncodingUTF8, false) autorelease];
}
- (BOOL)hasDirectoryPath {
  return CFURLHasDirectoryPath((CFURLRef) self);
}
/** The files of a program need no such access. */
- (BOOL)startAccessingSecurityScopedResource {
  return NO;
}
- (void)stopAccessingSecurityScopedResource {
}
- (BOOL)checkPromisedItemIsReachableAndReturnError:(NSError **)error {
  return [self checkResourceIsReachableAndReturnError:error];
}
- (NSDictionary *)promisedItemResourceValuesForKeys:(NSArray<NSURLResourceKey> *)keys error:(NSError **)error {
  return [self resourceValuesForKeys:keys error:error];
}
@end

typedef NS_ENUM(NSInteger, URLPart) { URLPartScheme, URLPartUser, URLPartPassword, URLPartHost, URLPartPort, URLPartPath, URLPartQuery, URLPartFragment };

@implementation NSURLComponents (NewerRanges)
/** Where a part is in the string of these components. */
- (NSRange)rangeOfPart:(URLPart)wanted {
  BOOL authority = self.percentEncodedHost || self.percentEncodedUser || self.percentEncodedPassword || self.port;
  struct { NSString *before, *text, *after; } parts[] = {
    { @"", self.scheme, @":" },
    { authority ? @"//" : @"", self.percentEncodedUser, @"" },
    { @":", self.percentEncodedPassword, @"" },
    { self.percentEncodedUser || self.percentEncodedPassword ? @"@" : @"", self.percentEncodedHost, @"" },
    { @":", self.port.stringValue, @"" },
    { @"", self.percentEncodedPath, @"" },
    { @"?", self.percentEncodedQuery, @"" },
    { @"#", self.percentEncodedFragment, @"" },
  };
  NSUInteger position = 0;
  for (URLPart part = URLPartScheme; ; part++) {
    NSString *text = parts[part].text;
    if (text || part == URLPartUser || part == URLPartHost) { // what is before these is there without them as well
      position += parts[part].before.length;
    }
    if (part == wanted) {
      return text ? NSMakeRange(position, text.length) : NSMakeRange(NSNotFound, 0);
    }
    if (text) {
      position += text.length + parts[part].after.length;
    }
  }
}
- (NSRange)rangeOfScheme {
  return [self rangeOfPart:URLPartScheme];
}
- (NSRange)rangeOfUser {
  return [self rangeOfPart:URLPartUser];
}
- (NSRange)rangeOfPassword {
  return [self rangeOfPart:URLPartPassword];
}
- (NSRange)rangeOfHost {
  return [self rangeOfPart:URLPartHost];
}
- (NSRange)rangeOfPort {
  return [self rangeOfPart:URLPartPort];
}
- (NSRange)rangeOfPath {
  return [self rangeOfPart:URLPartPath];
}
- (NSRange)rangeOfQuery {
  return [self rangeOfPart:URLPartQuery];
}
- (NSRange)rangeOfFragment {
  return [self rangeOfPart:URLPartFragment];
}
@end

@implementation NSFileManager (NewerFiles)
+ (void)load {
  method_exchangeImplementations(class_getInstanceMethod(self, @selector(URLForDirectory:inDomain:appropriateForURL:create:error:)),
                                 class_getInstanceMethod(self, @selector(unidbg_URLForDirectory:inDomain:appropriateForURL:create:error:)));
}
/** That of iOS 7.1 asks the file system whether it is a directory, and has no error when there is none in the domain. */
- (NSURL *)unidbg_URLForDirectory:(NSSearchPathDirectory)directory inDomain:(NSSearchPathDomainMask)domain appropriateForURL:(NSURL *)appropriate create:(BOOL)create
                            error:(NSError **)error {
  NSError *failure = nil;
  NSURL *url = [self unidbg_URLForDirectory:directory inDomain:domain appropriateForURL:appropriate create:create error:&failure];
  if (url) {
    return [NSURL fileURLWithPath:url.path isDirectory:YES];
  }
  if (error) {
    *error = failure ?: [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadUnknownError userInfo:nil];
  }
  return nil;
}
- (BOOL)getRelationship:(NSURLRelationship *)relationship ofDirectoryAtURL:(NSURL *)directory toItemAtURL:(NSURL *)item error:(NSError **)error {
  NSString *paths[2];
  for (int i = 0; i < 2; i++) {
    NSURL *url = i ? item : directory;
    if (![url checkResourceIsReachableAndReturnError:error]) {
      return NO;
    }
    paths[i] = url.URLByResolvingSymlinksInPath.path;
  }
  NSString *inside = [paths[0] isEqualToString:@"/"] ? @"/" : [paths[0] stringByAppendingString:@"/"];
  BOOL isDirectory = NO;
  [self fileExistsAtPath:paths[0] isDirectory:&isDirectory];
  *relationship = !isDirectory ? NSURLRelationshipOther
      : [paths[0] isEqualToString:paths[1]] ? NSURLRelationshipSame
      : [paths[1] hasPrefix:inside] ? NSURLRelationshipContains : NSURLRelationshipOther;
  return YES;
}
- (BOOL)getRelationship:(NSURLRelationship *)relationship ofDirectory:(NSSearchPathDirectory)directory inDomain:(NSSearchPathDomainMask)domain
            toItemAtURL:(NSURL *)item error:(NSError **)error {
  NSURL *url = [self URLForDirectory:directory inDomain:domain ?: NSAllDomainsMask appropriateForURL:nil create:NO error:error];
  return url && [self getRelationship:relationship ofDirectoryAtURL:url toItemAtURL:item error:error];
}
@end
