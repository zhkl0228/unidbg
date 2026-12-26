#import <Foundation/Foundation.h>
#import "../frameworks.h"

/** What a harness sets here is also what the connection to CommCenter tells of. */
@interface CTCarrier : NSObject
@property(nonatomic, copy, nullable) NSString *carrierName;
@property(nonatomic, copy, nullable) NSString *mobileCountryCode;
@property(nonatomic, copy, nullable) NSString *mobileNetworkCode;
@property(nonatomic, copy, nullable) NSString *isoCountryCode;
@property(nonatomic, assign) BOOL allowsVOIP;
@end

@interface CTTelephonyNetworkInfo : NSObject
@property(nonatomic, copy, nullable) NSString *dataServiceIdentifier;
@property(nonatomic, copy, nullable) NSString *currentRadioAccessTechnology;
@property(nonatomic, copy, nullable) void (^subscriberCellularProviderDidUpdateNotifier)(CTCarrier * _Nonnull);
@property(nonatomic, copy, nullable) void (^serviceSubscriberCellularProvidersDidUpdateNotifier)(NSString * _Nonnull);
- (CTCarrier * _Nonnull)subscriberCellularProvider;
- (NSDictionary<NSString *, CTCarrier *> * _Nonnull)serviceSubscriberCellularProviders;
- (NSDictionary<NSString *, NSString *> * _Nullable)serviceCurrentRadioAccessTechnology;
@end
