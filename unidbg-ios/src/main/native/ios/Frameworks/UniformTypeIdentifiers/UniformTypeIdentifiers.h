#import <Foundation/Foundation.h>

@interface UTType : NSObject <NSCopying, NSSecureCoding> {
  NSString *_identifier;
}
@property(readonly) NSString *identifier;
@property(readonly) NSString *preferredFilenameExtension;
@property(readonly) NSString *preferredMIMEType;
@property(readonly) NSString *localizedDescription;
@property(readonly) NSNumber *version;
@property(readonly) NSURL *referenceURL;
@property(readonly, getter=isDynamic) BOOL dynamic;
@property(readonly, getter=isDeclared) BOOL declared;
@property(readonly, getter=isPublicType) BOOL publicType;
@property(readonly) NSSet *supertypes;
@property(readonly) NSDictionary *tags;
@end

/** Those of the constants. */
@interface _UTCoreType : UTType
@end

/** The others that are declared, and dynamic ones. */
@interface _UTTaggedType : UTType
@end

/** Those that the target says to declare but does not. */
@interface _UTRuntimeConstantType : UTType
@end

/** The color of a device, of which the first byte says whether it is an index or a color. */
typedef struct {
  uint8_t indexed;
  union {
    int32_t index;
    uint8_t rgb[3];
  };
} _UTHardwareColor;
