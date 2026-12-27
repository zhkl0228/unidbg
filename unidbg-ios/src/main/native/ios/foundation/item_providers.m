#import <Foundation/Foundation.h>
#import <dlfcn.h>

// NSItemProvider, which hands over data in several types. The errors and names of files are those of iOS 27.2.

/** MobileCoreServices knows the types. It uses this library itself, so that it is loaded when the first type is looked at. */
static void *types(const char *function) {
  static void *library;
  static dispatch_once_t once;
  dispatch_once(&once, ^{ library = dlopen("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_NOW); });
  return dlsym(library, function);
}
static BOOL conforms(NSString *type, NSString *other) {
  Boolean (*function)(CFStringRef, CFStringRef) = types("UTTypeConformsTo");
  return function((__bridge CFStringRef) type, (__bridge CFStringRef) other);
}
static NSString *type_of_file(NSURL *file) {
  CFStringRef (*function)(CFStringRef, CFStringRef, CFStringRef) = types("UTTypeCreatePreferredIdentifierForTag");
  return CFBridgingRelease(function(CFSTR("public.filename-extension"), (__bridge CFStringRef) file.pathExtension, NULL));
}
/** The extension of files of the type, or of the first one that it conforms to which has any. */
static NSString *extension_of(NSString *type) {
  CFStringRef (*tag)(CFStringRef, CFStringRef) = types("UTTypeCopyPreferredTagWithClass");
  CFDictionaryRef (*declaration)(CFStringRef) = types("UTTypeCopyDeclaration");
  NSString *extension = CFBridgingRelease(tag((__bridge CFStringRef) type, CFSTR("public.filename-extension")));
  id parents = [CFBridgingRelease(declaration((__bridge CFStringRef) type)) objectForKey:@"UTTypeConformsTo"];
  for (NSString *parent in [parents isKindOfClass:NSString.class] ? @[parents] : parents) {
    extension = extension ?: extension_of(parent);
  }
  return extension;
}
static NSString *file_name(NSString *type, NSString *suggested) {
  CFStringRef (*description)(CFStringRef) = types("UTTypeCopyDescription");
  NSString *name = suggested ?: CFBridgingRelease(description((__bridge CFStringRef) type)) ?: @"Document";
  NSString *extension = extension_of(type);
  return extension && ![name.pathExtension isEqualToString:extension] ? [name stringByAppendingPathExtension:extension] : name;
}

static NSError *failure(NSInteger code, NSString *text, NSError *reason) {
  NSMutableDictionary *info = [NSMutableDictionary dictionaryWithObject:text forKey:NSLocalizedDescriptionKey];
  [info setValue:reason forKey:NSUnderlyingErrorKey];
  return [NSError errorWithDomain:NSItemProviderErrorDomain code:code userInfo:info];
}
static NSError *unavailable(NSString *type, NSError *reason) {
  return failure(NSItemProviderItemUnavailableError, [NSString stringWithFormat:@"Cannot load representation of type %@", type], reason);
}
static NSError *no_coercion(Class class, NSError *reason) {
  return failure(NSItemProviderUnavailableCoercionError, [NSString stringWithFormat:@"Could not coerce an item to class %@", class], reason);
}

/** The class of the first argument that a handler says it takes, nil when it takes any object. */
static Class wanted_class(id block) {
  struct { void *isa; int flags, reserved; void *invoke; uintptr_t *descriptor; } *literal = (__bridge void *) block;
  const int HAS_COPY = 1 << 25, HAS_SIGNATURE = 1 << 30;
  if (!(literal->flags & HAS_SIGNATURE)) {
    return Nil;
  }
  const char *signature = (const char *) literal->descriptor[literal->flags & HAS_COPY ? 4 : 2];
  const char *argument = strstr(signature, "@?0");
  if (!argument || strncmp(argument + 3, "@\"", 2) != 0) {
    return Nil;
  }
  const char *name = argument + 5;
  return NSClassFromString([[NSString alloc] initWithBytes:name length:strcspn(name, "\"<") encoding:NSUTF8StringEncoding]);
}

typedef void (^DataHandler)(NSData *data, NSError *error);
typedef void (^FileHandler)(NSURL *url, BOOL coordinated, NSError *error);

/** One of the types that a provider has. One of the three blocks is there. */
@interface UniDbgRepresentation : NSObject
@property (copy) NSString *type;
@property NSItemProviderFileOptions options;
@property (copy) NSProgress *(^data)(DataHandler);
@property (copy) NSProgress *(^file)(FileHandler);
@property (copy) NSItemProviderLoadHandler item;
@end

static NSData *url_data(NSURL *url) {
  NSArray *parts = @[url.relativeString, url.baseURL.absoluteString ?: @""];
  return [NSPropertyListSerialization dataWithPropertyList:parts format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
}

@implementation UniDbgRepresentation
/** An item may be the address of the file that has what the type says. */
- (BOOL)isFile:(id)item {
  return [item isKindOfClass:NSURL.class] && [item isFileURL] && !conforms(self.type, @"public.url");
}
/** What an item is as bytes. */
- (NSData *)dataOfItem:(id)item error:(NSError **)error {
  if ([item isKindOfClass:NSData.class]) {
    return item;
  } else if ([item isKindOfClass:NSURL.class]) {
    return [self isFile:item] ? [NSData dataWithContentsOfURL:item options:0 error:error] : url_data(item);
  } else if ([item isKindOfClass:NSString.class] && conforms(self.type, @"public.text")) {
    return [item dataUsingEncoding:NSUTF8StringEncoding];
  }
  return [NSKeyedArchiver archivedDataWithRootObject:item requiringSecureCoding:YES error:error];
}
- (void)loadData:(DataHandler)handler {
  if (self.data) {
    self.data(handler);
  } else if (self.file) {
    self.file(^(NSURL *url, BOOL coordinated, NSError *error) {
      NSData *data = url ? [NSData dataWithContentsOfURL:url options:0 error:&error] : nil;
      handler(data, data ? nil : error);
    });
  } else {
    self.item(^(id item, NSError *error) {
      NSData *data = item ? [self dataOfItem:item error:&error] : nil;
      handler(data, data ? nil : error);
    }, Nil, @{});
  }
}
@end

@implementation NSItemProvider {
  NSMutableArray<UniDbgRepresentation *> *representations;
  NSItemProviderLoadHandler preview;
}
- (NSItemProviderLoadHandler)previewImageHandler {
  return preview;
}
- (void)setPreviewImageHandler:(NSItemProviderLoadHandler)previewImageHandler {
  preview = [previewImageHandler copy];
}

- (instancetype)init {
  self = [super init];
  representations = [NSMutableArray new];
  return self;
}
- (instancetype)initWithObject:(id<NSItemProviderWriting>)object {
  self = [self init];
  [self registerObject:object visibility:NSItemProviderRepresentationVisibilityAll];
  return self;
}
- (instancetype)initWithItem:(id<NSSecureCoding>)item typeIdentifier:(NSString *)typeIdentifier {
  self = [super init];
  representations = [NSMutableArray new];
  if (item && typeIdentifier) {
    [self registerItemForTypeIdentifier:typeIdentifier loadHandler:^(NSItemProviderCompletionHandler handler, Class class, NSDictionary *options) {
      handler(item, nil);
    }];
  }
  return self;
}
- (instancetype)initWithContentsOfURL:(NSURL *)url {
  self = [self init];
  if (url.isFileURL) {
    [self registerFileRepresentationForTypeIdentifier:type_of_file(url) fileOptions:0 visibility:NSItemProviderRepresentationVisibilityAll
                                          loadHandler:^NSProgress *(FileHandler handler) {
      handler(url, NO, nil);
      return nil;
    }];
  }
  [self registerObject:url visibility:NSItemProviderRepresentationVisibilityAll];
  return self;
}
- (id)copyWithZone:(NSZone *)zone {
  NSItemProvider *copy = [[self class] new];
  @synchronized (representations) {
    [copy->representations setArray:representations];
  }
  copy.suggestedName = self.suggestedName;
  copy.previewImageHandler = self.previewImageHandler;
  return copy;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p> {types = %@}", self.class, self, self.registeredTypeIdentifiers];
}

- (void)add:(NSString *)type options:(NSItemProviderFileOptions)options set:(void (^)(UniDbgRepresentation *))set {
  UniDbgRepresentation *representation = [UniDbgRepresentation new];
  representation.type = type;
  representation.options = options;
  set(representation);
  @synchronized (representations) {
    NSUInteger old = [representations indexOfObjectPassingTest:^BOOL(UniDbgRepresentation *one, NSUInteger index, BOOL *stop) {
      return [one.type isEqualToString:type];
    }];
    if (old == NSNotFound) {
      [representations addObject:representation];
    } else {
      representations[old] = representation;
    }
  }
}
- (void)registerDataRepresentationForTypeIdentifier:(NSString *)typeIdentifier visibility:(NSItemProviderRepresentationVisibility)visibility
                                        loadHandler:(NSProgress *(^)(DataHandler))loadHandler {
  [self add:typeIdentifier options:0 set:^(UniDbgRepresentation *one) { one.data = loadHandler; }];
}
- (void)registerFileRepresentationForTypeIdentifier:(NSString *)typeIdentifier fileOptions:(NSItemProviderFileOptions)fileOptions
                                         visibility:(NSItemProviderRepresentationVisibility)visibility
                                        loadHandler:(NSProgress *(^)(FileHandler))loadHandler {
  [self add:typeIdentifier options:fileOptions set:^(UniDbgRepresentation *one) { one.file = loadHandler; }];
}
- (void)registerItemForTypeIdentifier:(NSString *)typeIdentifier loadHandler:(NSItemProviderLoadHandler)loadHandler {
  [self add:typeIdentifier options:0 set:^(UniDbgRepresentation *one) { one.item = loadHandler; }];
}
- (void)registerObject:(id<NSItemProviderWriting>)object visibility:(NSItemProviderRepresentationVisibility)visibility {
  NSArray *writable = [object respondsToSelector:@selector(writableTypeIdentifiersForItemProvider)]
      ? object.writableTypeIdentifiersForItemProvider : [[(id) object class] writableTypeIdentifiersForItemProvider];
  for (NSString *type in writable) {
    [self registerDataRepresentationForTypeIdentifier:type visibility:visibility loadHandler:^(DataHandler handler) {
      return [object loadDataWithTypeIdentifier:type forItemProviderCompletionHandler:handler];
    }];
  }
}
- (void)registerObjectOfClass:(Class<NSItemProviderWriting>)class visibility:(NSItemProviderRepresentationVisibility)visibility
                  loadHandler:(NSProgress *(^)(void (^)(__kindof id<NSItemProviderWriting>, NSError *)))loadHandler {
  for (NSString *type in [class writableTypeIdentifiersForItemProvider]) {
    [self registerDataRepresentationForTypeIdentifier:type visibility:visibility loadHandler:^(DataHandler handler) {
      return loadHandler(^(id<NSItemProviderWriting> object, NSError *error) {
        if (object) {
          [object loadDataWithTypeIdentifier:type forItemProviderCompletionHandler:handler];
        } else {
          handler(nil, error);
        }
      });
    }];
  }
}

- (NSArray<NSString *> *)registeredTypeIdentifiers {
  return [self registeredTypeIdentifiersWithFileOptions:0];
}
- (NSArray<NSString *> *)registeredTypeIdentifiersWithFileOptions:(NSItemProviderFileOptions)fileOptions {
  NSMutableArray *all = [NSMutableArray new];
  @synchronized (representations) {
    for (UniDbgRepresentation *one in representations) {
      if ((one.options & fileOptions) == fileOptions) {
        [all addObject:one.type];
      }
    }
  }
  return all;
}
/** The first one that has the type or one that conforms to it. */
- (UniDbgRepresentation *)representationOf:(NSString *)type options:(NSItemProviderFileOptions)options {
  @synchronized (representations) {
    for (UniDbgRepresentation *one in representations) {
      if ((one.options & options) == options && ([one.type isEqualToString:type] || conforms(one.type, type))) {
        return one;
      }
    }
  }
  return nil;
}
- (BOOL)hasItemConformingToTypeIdentifier:(NSString *)typeIdentifier {
  return [self representationOf:typeIdentifier options:0] != nil;
}
- (BOOL)hasRepresentationConformingToTypeIdentifier:(NSString *)typeIdentifier fileOptions:(NSItemProviderFileOptions)fileOptions {
  return [self representationOf:typeIdentifier options:fileOptions] != nil;
}
- (BOOL)canLoadObjectOfClass:(Class<NSItemProviderReading>)class {
  return [self representationForClass:class] != nil;
}
- (UniDbgRepresentation *)representationForClass:(Class<NSItemProviderReading>)class {
  for (NSString *type in [class readableTypeIdentifiersForItemProvider]) {
    UniDbgRepresentation *one = [self representationOf:type options:0];
    if (one) {
      return one;
    }
  }
  return nil;
}

/** The handlers that load are called at once, and the one that takes the result on a queue in the background. */
static void later(NSProgress *progress, dispatch_block_t block) {
  static dispatch_queue_t queue;
  static dispatch_once_t once;
  dispatch_once(&once, ^{ queue = dispatch_queue_create("com.apple.Foundation.NSItemProvider-callback-queue", DISPATCH_QUEUE_CONCURRENT); });
  dispatch_async(queue, ^{
    progress.completedUnitCount = progress.totalUnitCount;
    block();
  });
}

- (NSProgress *)loadDataRepresentationForTypeIdentifier:(NSString *)typeIdentifier completionHandler:(DataHandler)completionHandler {
  NSProgress *progress = [NSProgress discreteProgressWithTotalUnitCount:100];
  UniDbgRepresentation *one = [self representationOf:typeIdentifier options:0];
  if (one) {
    [one loadData:^(NSData *data, NSError *error) {
      later(progress, ^{ completionHandler(data, data ? nil : unavailable(one.type, error)); });
    }];
  } else {
    later(progress, ^{ completionHandler(nil, unavailable(typeIdentifier, nil)); });
  }
  return progress;
}

/** The file is in a directory of its own, which is gone when the handler returns. */
- (void)giveFile:(NSString *)name create:(BOOL (^)(NSURL *file, NSError **error))create to:(void (^)(NSURL *, BOOL, NSError *))handler type:(NSString *)type {
  NSFileManager *manager = NSFileManager.defaultManager;
  NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
  NSURL *directory = [NSURL fileURLWithPath:path isDirectory:YES];
  NSError *error = nil;
  NSURL *file = [directory URLByAppendingPathComponent:name];
  if ([manager createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:nil error:&error] && create(file, &error)) {
    handler(file, NO, nil);
  } else {
    handler(nil, NO, unavailable(type, error));
  }
  [manager removeItemAtURL:directory error:NULL];
}
- (void)copyFile:(NSURL *)url name:(NSString *)name to:(void (^)(NSURL *, BOOL, NSError *))handler type:(NSString *)type {
  [self giveFile:name create:^(NSURL *file, NSError **failed) {
    return [NSFileManager.defaultManager copyItemAtURL:url toURL:file error:failed];
  } to:handler type:type];
}
- (void)writeData:(NSData *)data to:(void (^)(NSURL *, BOOL, NSError *))handler type:(NSString *)type {
  [self giveFile:file_name(type, self.suggestedName) create:^(NSURL *file, NSError **failed) {
    return [data writeToURL:file options:0 error:failed];
  } to:handler type:type];
}
- (NSProgress *)loadFile:(NSString *)typeIdentifier inPlace:(BOOL)inPlace handler:(void (^)(NSURL *, BOOL, NSError *))handler {
  NSProgress *progress = [NSProgress discreteProgressWithTotalUnitCount:100];
  UniDbgRepresentation *one = [self representationOf:typeIdentifier options:0];
  if (one.file) {
    one.file(^(NSURL *url, BOOL coordinated, NSError *error) {
      later(progress, ^{
        if (!url) {
          handler(nil, NO, unavailable(one.type, error));
        } else if (inPlace && one.options & NSItemProviderFileOptionOpenInPlace) {
          handler(url, YES, nil);
        } else {
          [self copyFile:url name:url.lastPathComponent to:handler type:one.type];
        }
      });
    });
  } else if (one.item) {
    one.item(^(id item, NSError *error) {
      later(progress, ^{
        NSError *failed = error;
        if ([one isFile:item]) {
          [self copyFile:item name:file_name(typeIdentifier, self.suggestedName) to:handler type:one.type];
          return;
        }
        NSData *data = item ? [one dataOfItem:item error:&failed] : nil;
        if (data) {
          [self writeData:data to:handler type:typeIdentifier];
        } else {
          handler(nil, NO, unavailable(one.type, failed));
        }
      });
    }, Nil, @{});
  } else if (one) {
    [one loadData:^(NSData *data, NSError *error) {
      later(progress, ^{
        if (data) {
          [self writeData:data to:handler type:typeIdentifier];
        } else {
          handler(nil, NO, unavailable(one.type, error));
        }
      });
    }];
  } else {
    later(progress, ^{ handler(nil, NO, unavailable(typeIdentifier, nil)); });
  }
  return progress;
}
- (NSProgress *)loadFileRepresentationForTypeIdentifier:(NSString *)typeIdentifier completionHandler:(void (^)(NSURL *, NSError *))completionHandler {
  return [self loadFile:typeIdentifier inPlace:NO handler:^(NSURL *url, BOOL inPlace, NSError *error) { completionHandler(url, error); }];
}
- (NSProgress *)loadInPlaceFileRepresentationForTypeIdentifier:(NSString *)typeIdentifier
                                             completionHandler:(void (^)(NSURL *, BOOL, NSError *))completionHandler {
  return [self loadFile:typeIdentifier inPlace:YES handler:completionHandler];
}

- (NSProgress *)loadObjectOfClass:(Class<NSItemProviderReading>)class completionHandler:(void (^)(__kindof id<NSItemProviderReading>, NSError *))completionHandler {
  NSProgress *progress = [NSProgress discreteProgressWithTotalUnitCount:100];
  UniDbgRepresentation *one = [self representationForClass:class];
  if (one) {
    [one loadData:^(NSData *data, NSError *error) {
      later(progress, ^{
        NSError *failed = nil;
        id object = data ? [class objectWithItemProviderData:data typeIdentifier:one.type error:&failed] : nil;
        completionHandler(object, object ? nil : data ? no_coercion(class, failed) : unavailable(one.type, error));
      });
    }];
  } else {
    later(progress, ^{ completionHandler(nil, no_coercion(class, nil)); });
  }
  return progress;
}

/** The block says with the type of its argument what it wants: the item itself, or an object made of its data. */
- (void)give:(id)item of:(UniDbgRepresentation *)one as:(Class)class to:(NSItemProviderCompletionHandler)handler {
  NSString *type = one.type;
  NSError *error = nil;
  if (!class || [item isKindOfClass:class]) {
    handler(item, nil);
  } else if ([item isKindOfClass:NSURL.class] && class == NSString.class) {
    NSString *text = [one isFile:item] ? [NSString stringWithContentsOfURL:item encoding:NSUTF8StringEncoding error:&error] : [item absoluteString];
    handler(text, text ? nil : no_coercion(class, error));
  } else if ([item isKindOfClass:NSURL.class] && class == NSData.class) {
    NSData *data = [item isFileURL] ? [NSData dataWithContentsOfURL:item options:0 error:&error] : url_data(item);
    handler(data, data ? nil : unavailable(type, error));
  } else if ([item isKindOfClass:NSData.class] && [class conformsToProtocol:@protocol(NSItemProviderReading)]) {
    BOOL readable = NO;
    for (NSString *one in [class readableTypeIdentifiersForItemProvider]) {
      readable |= conforms(type, one);
    }
    id object = readable ? [class objectWithItemProviderData:item typeIdentifier:type error:NULL] : nil;
    handler(object, object ? nil : failure(NSItemProviderUnexpectedValueClassError, [NSString stringWithFormat:@"Cannot load an object of class %@", class], nil));
  } else {
    handler(nil, no_coercion(class, nil));
  }
}
- (void)loadItemForTypeIdentifier:(NSString *)typeIdentifier options:(NSDictionary *)options completionHandler:(NSItemProviderCompletionHandler)completionHandler {
  if (!completionHandler) {
    return;
  }
  UniDbgRepresentation *one = [self representationOf:typeIdentifier options:0];
  Class class = wanted_class(completionHandler);
  if (!one) {
    later(nil, ^{ completionHandler(nil, unavailable(typeIdentifier, nil)); });
  } else if (one.item) {
    one.item(^(id item, NSError *error) {
      later(nil, ^{
        if (item) {
          [self give:item of:one as:class to:completionHandler];
        } else {
          completionHandler(nil, error);
        }
      });
    }, class, options);
  } else {
    [one loadData:^(NSData *data, NSError *error) {
      later(nil, ^{
        if (data) {
          [self give:data of:one as:class to:completionHandler];
        } else {
          completionHandler(nil, unavailable(one.type, error));
        }
      });
    }];
  }
}
- (void)loadPreviewImageWithOptions:(NSDictionary *)options completionHandler:(NSItemProviderCompletionHandler)completionHandler {
  NSItemProviderLoadHandler handler = self.previewImageHandler;
  if (handler) {
    handler(completionHandler, wanted_class(completionHandler), options);
  } else {
    later(nil, ^{ completionHandler(nil, failure(NSItemProviderItemUnavailableError, @"Cannot load preview.", nil)); });
  }
}
@end

@interface NSString (ItemProvider) <NSItemProviderReading, NSItemProviderWriting>
@end
@implementation NSString (ItemProvider)
+ (NSArray<NSString *> *)writableTypeIdentifiersForItemProvider {
  return @[@"public.utf8-plain-text"];
}
+ (NSArray<NSString *> *)readableTypeIdentifiersForItemProvider {
  return @[@"public.utf8-plain-text", @"public.utf16-external-plain-text", @"public.utf16-plain-text", @"public.plain-text", @"public.url"];
}
- (NSProgress *)loadDataWithTypeIdentifier:(NSString *)typeIdentifier forItemProviderCompletionHandler:(DataHandler)completionHandler {
  completionHandler([self dataUsingEncoding:NSUTF8StringEncoding], nil);
  return nil;
}
+ (instancetype)objectWithItemProviderData:(NSData *)data typeIdentifier:(NSString *)typeIdentifier error:(NSError **)outError {
  NSString *string;
  if (conforms(typeIdentifier, @"public.url")) {
    string = [[NSURL objectWithItemProviderData:data typeIdentifier:typeIdentifier error:NULL] absoluteString];
  } else {
    BOOL wide = [typeIdentifier isEqualToString:@"public.utf16-external-plain-text"] || [typeIdentifier isEqualToString:@"public.utf16-plain-text"];
    string = [[NSString alloc] initWithData:data encoding:wide ? NSUTF16StringEncoding : NSUTF8StringEncoding];
  }
  if (!string && outError) {
    NSString *text = @"A string could not be instantiated because of an unknown error.";
    *outError = [NSError errorWithDomain:NSCocoaErrorDomain code:NSCoderReadCorruptError userInfo:@{NSDebugDescriptionErrorKey: text}];
  }
  return string ? [[self alloc] initWithString:string] : nil;
}
@end

@interface NSURL (ItemProvider) <NSItemProviderReading, NSItemProviderWriting>
@end
@implementation NSURL (ItemProvider)
+ (NSArray<NSString *> *)writableTypeIdentifiersForItemProvider {
  return @[@"public.url"];
}
+ (NSArray<NSString *> *)readableTypeIdentifiersForItemProvider {
  return @[@"public.url"];
}
- (NSArray<NSString *> *)writableTypeIdentifiersForItemProvider {
  return self.isFileURL ? @[@"public.file-url", @"public.url"] : @[@"public.url"];
}
- (NSProgress *)loadDataWithTypeIdentifier:(NSString *)typeIdentifier forItemProviderCompletionHandler:(DataHandler)completionHandler {
  completionHandler(url_data(self), nil);
  return nil;
}
+ (instancetype)objectWithItemProviderData:(NSData *)data typeIdentifier:(NSString *)typeIdentifier error:(NSError **)outError {
  NSArray *parts = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL];
  if ([parts isKindOfClass:NSArray.class]) {
    NSString *base = parts[1];
    return [self URLWithString:parts[0] relativeToURL:base.length ? [NSURL URLWithString:base] : nil];
  }
  NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
  NSURL *url = string ? [self URLWithString:string] : nil;
  if (!url && outError) {
    NSString *text = [NSString stringWithFormat:@"A URL cannot be instantiated from a representation of type “%@” even after treating it as a string.", typeIdentifier];
    *outError = [NSError errorWithDomain:NSCocoaErrorDomain code:NSCoderReadCorruptError userInfo:@{NSDebugDescriptionErrorKey: text}];
  }
  return url;
}
@end
