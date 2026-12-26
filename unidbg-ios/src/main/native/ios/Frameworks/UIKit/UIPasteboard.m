#import "graphics.h"

// A pasteboard of the process, which nothing else writes to. The answers for the types were sampled with macOS.

NSString *const UIPasteboardNameGeneral = @"com.apple.UIKit.pboard.general";
NSString *const UIPasteboardChangedNotification = @"UIPasteboardChangedNotification";
NSString *const UIPasteboardRemovedNotification = @"UIPasteboardRemovedNotification";
NSString *const UIPasteboardChangedTypesAddedKey = @"UIPasteboardChangedTypesAddedKey";
NSString *const UIPasteboardChangedTypesRemovedKey = @"UIPasteboardChangedTypesRemovedKey";
NSString *const UIPasteboardOptionExpirationDate = @"expirationDate";
NSString *const UIPasteboardOptionLocalOnly = @"localOnly";
NSString *const UIPasteboardTypeAutomatic = @"com.apple.uikit.type-automatic";
NSArray *UIPasteboardTypeListString;
NSArray *UIPasteboardTypeListURL;
NSArray *UIPasteboardTypeListImage;
NSArray *UIPasteboardTypeListColor;

#define TEXT @"public.utf8-plain-text"
#define URL_TYPE @"public.url"
#define PNG @"public.png"
#define COLOR @"com.apple.uikit.color"

static NSMutableDictionary *pasteboards; // by name

@interface UIPasteboard : NSObject
@property(nonatomic, readonly) NSString *name;
@property(nonatomic, readonly) NSInteger changeCount;
@property(nonatomic, getter=isPersistent) BOOL persistent;
@property(nonatomic, copy) NSArray *items; // dictionaries with the values of the types
@property(nonatomic, copy) NSArray *strings;
@property(nonatomic, copy) NSArray *URLs;
@property(nonatomic, copy) NSArray *images;
@property(nonatomic, copy) NSArray *colors;
@end

@implementation UIPasteboard

@synthesize items;

+ (void)initialize {
  if (self == [UIPasteboard class]) {
    pasteboards = [[NSMutableDictionary alloc] init];
  }
}
+ (void)load {
  @autoreleasepool {
    UIPasteboardTypeListString = [@[TEXT, @"public.text"] retain];
    UIPasteboardTypeListURL = [@[URL_TYPE] retain];
    UIPasteboardTypeListImage = [@[PNG, @"public.jpeg", @"com.compuserve.gif", @"com.apple.uikit.image"] retain];
    UIPasteboardTypeListColor = [@[COLOR] retain];
  }
}
+ (UIPasteboard *)generalPasteboard {
  return [self pasteboardWithName:UIPasteboardNameGeneral create:YES];
}
+ (UIPasteboard *)pasteboardWithName:(NSString *)name create:(BOOL)create {
  @synchronized (pasteboards) {
    UIPasteboard *pasteboard = pasteboards[name];
    if (!pasteboard && create) {
      pasteboards[name] = pasteboard = [[[UIPasteboard alloc] init] autorelease];
      pasteboard->_name = [name copy];
      pasteboard->items = [@[] retain];
    }
    return pasteboard;
  }
}
+ (UIPasteboard *)pasteboardWithUniqueName {
  return [self pasteboardWithName:[NSUUID UUID].UUIDString create:YES];
}
+ (void)removePasteboardWithName:(NSString *)name {
  UIPasteboard *pasteboard;
  @synchronized (pasteboards) {
    pasteboard = [[pasteboards[name] retain] autorelease];
    [pasteboards removeObjectForKey:name];
  }
  if (pasteboard) {
    [[NSNotificationCenter defaultCenter] postNotificationName:UIPasteboardRemovedNotification object:pasteboard];
  }
}

- (void)dealloc {
  [_name release];
  [items release];
  [super dealloc];
}
- (void)setItems:(NSArray *)list {
  @synchronized (self) {
    [items autorelease];
    items = [list copy] ?: [@[] retain];
    _changeCount++;
  }
  [[NSNotificationCenter defaultCenter] postNotificationName:UIPasteboardChangedNotification object:self];
}
- (void)setItems:(NSArray *)list options:(NSDictionary *)options {
  self.items = list;
}
- (void)addItems:(NSArray *)list {
  self.items = [self.items arrayByAddingObjectsFromArray:list];
}
- (NSInteger)numberOfItems {
  return self.items.count;
}

static id valueOf(NSDictionary *item, NSString *type) {
  return item[type] ?: [type isEqual:@"public.text"] ? item[TEXT] : nil;
}

static NSData *dataOf(NSDictionary *item, NSString *type) {
  id value = valueOf(item, type);
  return [value isKindOfClass:[NSString class]] ? [value dataUsingEncoding:NSUTF8StringEncoding] : value;
}

- (NSArray *)pasteboardTypes {
  return [self.items.firstObject allKeys] ?: @[];
}
- (NSArray *)pasteboardTypesForItemSet:(NSIndexSet *)set {
  NSMutableArray *types = [NSMutableArray array];
  for (NSDictionary *item in set ? [self.items objectsAtIndexes:set] : self.items) {
    [types addObject:item.allKeys];
  }
  return types;
}
- (NSIndexSet *)itemSetWithPasteboardTypes:(NSArray *)types {
  return [self.items indexesOfObjectsPassingTest:^BOOL(NSDictionary *item, NSUInteger index, BOOL *stop) {
    return [self item:item has:types];
  }];
}
- (BOOL)item:(NSDictionary *)item has:(NSArray *)types {
  for (NSString *type in types) {
    if (valueOf(item, type)) {
      return YES;
    }
  }
  return NO;
}
- (BOOL)containsPasteboardTypes:(NSArray *)types {
  return [self item:self.items.firstObject has:types];
}
- (NSData *)dataForPasteboardType:(NSString *)type {
  return dataOf(self.items.firstObject, type);
}
- (id)valueForPasteboardType:(NSString *)type {
  return valueOf(self.items.firstObject, type);
}
- (void)setData:(NSData *)data forPasteboardType:(NSString *)type {
  self.items = @[@{type: data}];
}
- (void)setValue:(id)value forPasteboardType:(NSString *)type {
  self.items = @[@{type: value}];
}

/** What the block makes of the items, without those it gives nil for. */
- (NSArray *)map:(id (^)(NSDictionary *item))block {
  NSMutableArray *list = [NSMutableArray array];
  for (NSDictionary *item in self.items) {
    id value = block(item);
    if (value) {
      [list addObject:value];
    }
  }
  return list;
}
- (void)setValues:(NSArray *)values as:(NSString *)type {
  NSMutableArray *list = [NSMutableArray array];
  for (id value in values) {
    [list addObject:@{type: value}];
  }
  self.items = list;
}
// An URL is a string too, and a string can be an URL
- (NSArray *)strings {
  return [self map:^id(NSDictionary *item) {
    return item[TEXT] ?: item[URL_TYPE] ? [[[NSString alloc] initWithData:item[URL_TYPE] encoding:NSUTF8StringEncoding] autorelease] : nil;
  }];
}
- (void)setStrings:(NSArray *)strings {
  [self setValues:strings as:TEXT];
}
- (NSArray *)URLs {
  NSMutableArray *list = [NSMutableArray array];
  for (NSString *string in self.strings) {
    NSURL *url = [NSURL URLWithString:string];
    if (url.scheme) {
      [list addObject:url];
    }
  }
  return list;
}
- (void)setURLs:(NSArray *)urls {
  NSMutableArray *list = [NSMutableArray array];
  for (NSURL *url in urls) {
    [list addObject:[url.absoluteString dataUsingEncoding:NSUTF8StringEncoding]];
  }
  [self setValues:list as:URL_TYPE];
}
- (NSArray *)images {
  return [self map:^id(NSDictionary *item) {
    return item[PNG] ? [[[UIImage alloc] initWithData:item[PNG] scale:1] autorelease] : nil;
  }];
}
- (void)setImages:(NSArray *)images {
  NSMutableArray *list = [NSMutableArray array];
  for (UIImage *image in images) {
    [list addObject:UIImagePNGRepresentation(image)];
  }
  [self setValues:list as:PNG];
}
- (NSArray *)colors {
  return [self map:^id(NSDictionary *item) {
    return item[COLOR];
  }];
}
- (void)setColors:(NSArray *)colors {
  [self setValues:colors as:COLOR];
}

#define FIRST(type, name, setter, all, has) \
- (type *)name { \
  return self.all.firstObject; \
} \
- (void)setter:(type *)value { \
  self.all = value ? @[value] : @[]; \
} \
- (BOOL)has { \
  return self.all.count > 0; \
}
FIRST(NSURL, URL, setURL, URLs, hasURLs)
FIRST(NSString, string, setString, strings, hasStrings)
FIRST(UIImage, image, setImage, images, hasImages)
FIRST(UIColor, color, setColor, colors, hasColors)

@end
