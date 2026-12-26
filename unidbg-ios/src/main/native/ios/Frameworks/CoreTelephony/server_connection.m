#import <IOKit/IOKitLib.h>
#import <errno.h>
#import "CoreTelephony.h"
#import "../cf_object.h"

// The private functions with which libMobileGestalt asks CommCenter, the process that talks to the baseband. Their parameters
// are those that it gives. The values of the constants are the ones of a Mac.

#define CONSTANT(name) const CFStringRef name = CFSTR(#name);

const CFStringRef kAPNCapability = CFSTR("apn");
const CFStringRef kC2KDeviceCapability = CFSTR("c2k-device");
const CFStringRef kCallForwardingCapability = CFSTR("call-forwarding");
const CFStringRef kCallWaitingCapability = CFSTR("call-waiting");
const CFStringRef kCallerIDCapability = CFSTR("caller-id");
const CFStringRef kCellBroadcastCapability = CFSTR("cell-broadcast");
const CFStringRef kLTEDeviceCapability = CFSTR("lte-device");
const CFStringRef kOTAActivationCapability = CFSTR("ota-activation");
const CFStringRef kSIMCapability = CFSTR("sim");
const CFStringRef kSIMPhonebookCapability = CFSTR("sim-phonebook");
const CFStringRef kUMTSDeviceCapability = CFSTR("umts-device");
CONSTANT(kSimultaneousCallAndDataSupported)
CONSTANT(kSimultaneousCallAndDataCurrentlySupported)
CONSTANT(kConferenceCallType)
CONSTANT(kConferenceCallType3Party)
CONSTANT(kConferenceCallType6Party)
CONSTANT(kConferenceCallTypeUnknown)

CONSTANT(kCTDataConnectionServiceTypeWirelessModemTraffic)
CONSTANT(kCTMobileEquipmentInfoICCID)
CONSTANT(kCTMobileEquipmentInfoIMEI)
CONSTANT(kCTMobileEquipmentInfoMEID)
CONSTANT(kCTPostponementStatus)
CONSTANT(kCTPostponementStatusActivated)
CONSTANT(kCTPostponementStatusError)
CONSTANT(kCTPostponementStatusNotReady)
CONSTANT(kCTPostponementStatusReady)
CONSTANT(kCTPostponementStatusRejected)
CONSTANT(kCTRegistrationDataRate2G)
CONSTANT(kCTRegistrationDataRate3G)
CONSTANT(kCTRegistrationDataRate4G)
CONSTANT(kCTSIMSupportSIMStatusMemoryFailure)
CONSTANT(kCTSIMSupportSIMStatusNotInserted)
CONSTANT(kCTSIMSupportSIMStatusNotReady)
CONSTANT(kCTSIMSupportSIMStatusReady)
CONSTANT(kCTSIMSupportSIMTrayInsertedWithSIM)
CONSTANT(kCTSettingCallCapabilitiesChangedNotification)
CONSTANT(kCTWirelessTechnologyLTE)

/** The domain is 0 without an error, 1 for one of errno.h and 2 for one of mach. */
typedef struct {
  int32_t domain;
  int32_t error;
} CTError;

typedef const struct __CTServerConnection *CTServerConnectionRef;

static DEFINE_TYPE(getConnectionType, "CTServerConnection")

/** Nothing ever changes, so that the callback is never called. */
CTServerConnectionRef _CTServerConnectionCreate(CFAllocatorRef allocator, void *callback, void *context) {
  TRACE("callback=%p", callback);
  return createObject(allocator, getConnectionType(), sizeof(CFRuntimeBase));
}

static CTError give(CFTypeRef value, CFTypeRef *out) {
  *out = CFRetain(value);
  return (CTError) {0, 0};
}

/** For what is not known. */
static CTError refuse(CFTypeRef *out) {
  *out = NULL;
  return (CTError) {1, ENOTSUP};
}

static CTCarrier *getCarrier() {
  return [[[[CTTelephonyNetworkInfo alloc] init] autorelease] subscriberCellularProvider];
}

#pragma mark - The baseband

/** The device tree has the number, as text that ends with 0. An iPad without a baseband has none. */
CTError _CTServerConnectionCopyMobileEquipmentInfo(CTServerConnectionRef connection, CFTypeRef *info) {
  TRACE("");
  io_registry_entry_t baseband = IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/baseband");
  CFDataRef imei = IORegistryEntryCreateCFProperty(baseband, CFSTR("device-imei"), NULL, 0);
  IOObjectRelease(baseband);
  if (!imei) {
    return refuse(info);
  }
  CTError error = give(@{
      (id) kCTMobileEquipmentInfoIMEI: @((const char *) CFDataGetBytePtr(imei)),
      (id) kCTMobileEquipmentInfoICCID: @"88888888888888888888",
  }, info);
  CFRelease(imei);
  return error;
}

/** That of iOS 7.1.2 for the iPhone 5s. */
CTError _CTServerConnectionCopyFirmwareVersion(CTServerConnectionRef connection, CFTypeRef *version) {
  TRACE("");
  return give(CFSTR("2.18.02"), version);
}

CTError _CTServerConnectionCopyFirmwareSecurityInfo(CTServerConnectionRef connection, CFTypeRef *info) {
  TRACE("");
  return refuse(info);
}

CTError _CTServerConnectionCopyFirmwarePreflightInfo(CTServerConnectionRef connection, CFTypeRef *info) {
  TRACE("");
  return refuse(info);
}

CTError _CTServerConnectionCopyFirmwareManifestData(CTServerConnectionRef connection, CFTypeRef *manifest) {
  TRACE("");
  return refuse(manifest);
}

CTError _CTServerConnectionCopyFirmwareManifestStatus(CTServerConnectionRef connection, CFTypeRef *status) {
  TRACE("");
  return refuse(status);
}

#pragma mark - The SIM and its network

CTError _CTServerConnectionGetSIMStatus(CTServerConnectionRef connection, CFTypeRef *status) {
  TRACE("");
  return give(kCTSIMSupportSIMStatusReady, status);
}

CTError _CTServerConnectionGetSIMTrayStatus(CTServerConnectionRef connection, CFTypeRef *status) {
  TRACE("");
  return give(kCTSIMSupportSIMTrayInsertedWithSIM, status);
}

CTError _CTServerConnectionCopyPostponementStatus(CTServerConnectionRef connection, CFTypeRef *info) {
  TRACE("");
  return give(@{(id) kCTPostponementStatus: (id) kCTPostponementStatusActivated}, info);
}

CTError _CTServerConnectionCopyLastKnownMobileSubscriberCountryCode(CTServerConnectionRef connection, CFTypeRef *code) {
  TRACE("");
  return give(getCarrier().mobileCountryCode, code);
}

CTError _CTServerConnectionCopyMobileSubscriberNetworkCode(CTServerConnectionRef connection, CFTypeRef *code) {
  TRACE("");
  return give(getCarrier().mobileNetworkCode, code);
}

CTError _CTServerConnectionCopyCarrierBundleInfoArray(CTServerConnectionRef connection, CFTypeRef *info) {
  TRACE("");
  return refuse(info);
}

CTError _CTServerConnectionGetActiveWirelessTechnology(CTServerConnectionRef connection, CFTypeRef *technology) {
  TRACE("");
  return give(kCTWirelessTechnologyLTE, technology);
}

/** The hotspot is off. A context that is active has a number from 0. */
CTError _CTServerConnectionGetPacketContextActiveByServiceType(CTServerConnectionRef connection, CFStringRef type, Boolean *active, int *context) {
  TRACE("type=%s", [(NSString *) type UTF8String]);
  *active = FALSE;
  *context = -1;
  return (CTError) {0, 0};
}

CTError _CTServerConnectionCopySystemCapabilities(CTServerConnectionRef connection, CFTypeRef *capabilities, Boolean *success) {
  TRACE("");
  *success = TRUE;
  return give(@{
      (id) kAPNCapability: @YES,
      (id) kC2KDeviceCapability: @NO,
      (id) kCallForwardingCapability: @YES,
      (id) kCallWaitingCapability: @YES,
      (id) kCallerIDCapability: @YES,
      (id) kCellBroadcastCapability: @YES,
      (id) kLTEDeviceCapability: @YES,
      (id) kOTAActivationCapability: @NO,
      (id) kSIMCapability: @YES,
      (id) kSIMPhonebookCapability: @YES,
      (id) kUMTSDeviceCapability: @YES,
      (id) kSimultaneousCallAndDataSupported: @YES,
      (id) kSimultaneousCallAndDataCurrentlySupported: @YES,
      (id) kConferenceCallType: (id) kConferenceCallType6Party,
  }, capabilities);
}

CFArrayRef CTRegistrationCopySupportedDataRates() {
  TRACE("");
  return CFRetain(@[(id) kCTRegistrationDataRate2G, (id) kCTRegistrationDataRate3G, (id) kCTRegistrationDataRate4G]);
}

#pragma mark - The notifications of CommCenter, of which there are none

static DEFINE_TYPE(getCenterType, "CTTelephonyCenter")

CFTypeRef CTTelephonyCenterGetDefault() {
  static dispatch_once_t once;
  static CFTypeRef center;
  dispatch_once(&once, ^{
    center = createObject(NULL, getCenterType(), sizeof(CFRuntimeBase));
  });
  return center;
}

void CTTelephonyCenterAddObserver(CFTypeRef center, const void *observer, CFNotificationCallback callback, CFStringRef name, const void *object, CFNotificationSuspensionBehavior behavior) {
  TRACE("callback=%p", callback);
}

void CTTelephonyCenterRemoveObserver(CFTypeRef center, const void *observer, CFStringRef name, const void *object) {
  TRACE("observer=%p", observer);
}
