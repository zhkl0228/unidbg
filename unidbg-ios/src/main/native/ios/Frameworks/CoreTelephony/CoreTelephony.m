#import "CoreTelephony.h"

// The iPhone has one SIM, with which it is in the network of its carrier

NSString *const CTRadioAccessTechnologyLTE = @"CTRadioAccessTechnologyLTE";
NSString *const CTRadioAccessTechnologyGPRS = @"CTRadioAccessTechnologyGPRS";
NSString *const CTRadioAccessTechnologyEdge = @"CTRadioAccessTechnologyEdge";
NSString *const CTRadioAccessTechnologyWCDMA = @"CTRadioAccessTechnologyWCDMA";
NSString *const CTRadioAccessTechnologyHSDPA = @"CTRadioAccessTechnologyHSDPA";
NSString *const CTRadioAccessTechnologyHSUPA = @"CTRadioAccessTechnologyHSUPA";
NSString *const CTRadioAccessTechnologyCDMA1x = @"CTRadioAccessTechnologyCDMA1x";
NSString *const CTRadioAccessTechnologyeHRPD = @"CTRadioAccessTechnologyeHRPD";
NSString *const CTRadioAccessTechnologyCDMAEVDORev0 = @"CTRadioAccessTechnologyCDMAEVDORev0";
NSString *const CTRadioAccessTechnologyCDMAEVDORevA = @"CTRadioAccessTechnologyCDMAEVDORevA";
NSString *const CTRadioAccessTechnologyCDMAEVDORevB = @"CTRadioAccessTechnologyCDMAEVDORevB";
NSString *const CTRadioAccessTechnologyNRNSA = @"CTRadioAccessTechnologyNRNSA";
NSString *const CTRadioAccessTechnologyNR = @"CTRadioAccessTechnologyNR";

NSString *const CTCallStateDisconnected = @"CTCallStateDisconnected";
NSString *const CTServiceRadioAccessTechnologyDidChangeNotification = @"CTServiceRadioAccessTechnologyDidChangeNotification";
NSString *const CTRadioAccessTechnologyDidChangeNotification = @"CTRadioAccessTechnologyDidChangeNotification";

/** What systems with more than one SIM call the service of the first. */
static NSString *const service = @"0000000100000001";

@implementation CTCarrier
- (id)init {
  if (self = [super init]) {
    self.carrierName = @"中国联通";
    self.mobileCountryCode = @"460";
    self.mobileNetworkCode = @"01";
    self.isoCountryCode = @"cn";
    self.allowsVOIP = YES;
  }
  return self;
}
- (void)dealloc {
  self.carrierName = nil;
  self.mobileCountryCode = nil;
  self.mobileNetworkCode = nil;
  self.isoCountryCode = nil;
  [super dealloc];
}
@end

@implementation CTTelephonyNetworkInfo
- (id)init {
  if (self = [super init]) {
    self.dataServiceIdentifier = service;
    self.currentRadioAccessTechnology = CTRadioAccessTechnologyLTE;
  }
  return self;
}
- (CTCarrier *)subscriberCellularProvider {
  static dispatch_once_t once;
  static CTCarrier *carrier;
  dispatch_once(&once, ^{
    carrier = [[CTCarrier alloc] init];
  });
  return carrier;
}
- (NSDictionary<NSString *, CTCarrier *> *)serviceSubscriberCellularProviders {
  return @{service: self.subscriberCellularProvider};
}
- (NSDictionary<NSString *, NSString *> *)serviceCurrentRadioAccessTechnology {
  NSString *technology = self.currentRadioAccessTechnology;
  return technology ? @{service: technology} : nil;
}
- (void)dealloc {
  self.dataServiceIdentifier = nil;
  self.currentRadioAccessTechnology = nil;
  self.subscriberCellularProviderDidUpdateNotifier = nil;
  self.serviceSubscriberCellularProvidersDidUpdateNotifier = nil;
  [super dealloc];
}
@end
