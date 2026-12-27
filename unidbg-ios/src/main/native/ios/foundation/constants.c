#include <CoreFoundation/CoreFoundation.h>

// The constants that CoreFoundation, CFNetwork and SystemConfiguration have since iOS 8, by their values on a newer system.
// Whatever uses one of the other two links CoreFoundation as well.

#define CONSTANT(name, value) const CFStringRef name = CFSTR(value)
#define SAME(name) CONSTANT(name, #name)
#define URL(name) CONSTANT(kCFURL##name, "NSURL" #name)

URL(AddedToDirectoryDateKey);
URL(CanonicalPathKey);
URL(DirectoryEntryCountKey);
URL(DocumentIdentifierKey);
URL(FileContentIdentifierKey);
URL(FileIdentifierKey);
URL(FileProtectionComplete);
URL(FileProtectionCompleteUnlessOpen);
URL(FileProtectionCompleteUntilFirstUserAuthentication);
URL(FileProtectionCompleteWhenUserInactive);
URL(FileProtectionKey);
URL(FileProtectionNone);
URL(GenerationIdentifierKey);
URL(IsPurgeableKey);
URL(IsSparseKey);
URL(MayHaveExtendedAttributesKey);
URL(MayShareFileContentKey);
URL(UbiquitousItemIsExcludedFromSyncKey);
URL(UbiquitousItemIsSyncPausedKey);
URL(UbiquitousItemSupportedSyncControlsKey);
URL(VolumeAvailableCapacityForImportantUsageKey);
URL(VolumeAvailableCapacityForOpportunisticUsageKey);
URL(VolumeIsEncryptedKey);
URL(VolumeIsRootFileSystemKey);
URL(VolumeMountFromLocationKey);
URL(VolumeSubtypeKey);
URL(VolumeSupportsAccessPermissionsKey);
URL(VolumeSupportsCompressionKey);
URL(VolumeSupportsExclusiveRenamingKey);
URL(VolumeSupportsFileCloningKey);
URL(VolumeSupportsFileProtectionKey);
URL(VolumeSupportsImmutableFilesKey);
URL(VolumeSupportsSwapRenamingKey);
URL(VolumeTypeNameKey);

SAME(NSURLContentTypeKey);
SAME(kCFStreamNetworkServiceTypeCallSignaling);
SAME(kCFStreamPropertyAllowConstrainedNetworkAccess);
SAME(kCFStreamPropertyAllowExpensiveNetworkAccess);
SAME(kCFStreamPropertyConnectionIsExpensive);
SAME(kCFStreamPropertySocketExtendedBackgroundIdleMode);
CONSTANT(kCFErrorLocalizedFailureKey, "NSLocalizedFailure");
CONSTANT(kCFBanglaCalendar, "bangla");
CONSTANT(kCFDangiCalendar, "dangi");
CONSTANT(kCFGujaratiCalendar, "gujarati");
CONSTANT(kCFIslamicTabularCalendar, "islamic-tbla");
CONSTANT(kCFIslamicUmmAlQuraCalendar, "islamic-umalqura");
CONSTANT(kCFKannadaCalendar, "kannada");
CONSTANT(kCFMalayalamCalendar, "malayalam");
CONSTANT(kCFMarathiCalendar, "marathi");
CONSTANT(kCFOdiaCalendar, "odia");
CONSTANT(kCFTamilCalendar, "tamil");
CONSTANT(kCFTeluguCalendar, "telugu");
CONSTANT(kCFVietnameseCalendar, "vietnamese");
CONSTANT(kCFVikramCalendar, "vikram");
CONSTANT(kCFNumberFormatterMinGroupingDigits, "kCFNumberFormatterMinGroupingDigitsKey");
CONSTANT(kCFURLIsApplicationKey, "_NSURLIsApplicationKey");
CONSTANT(kCFHTTPAuthenticationSchemeKerberos, "Kerberos");
CONSTANT(kCFHTTPVersion2_0, "HTTP/2.0");
CONSTANT(kCFHTTPVersion3_0, "HTTP/3.0");
CONSTANT(kCFNetworkProxiesProxyAutoConfigJavaScript, "ProxyAutoConfigJavaScript");
CONSTANT(kCFProxyAutoConfigurationHTTPResponseKey, "kCFProxyAutoConfigurationHTTPResponse");
CONSTANT(kSCPropNetProxiesFTPUser, "FTPUser");
CONSTANT(kSCPropNetProxiesGopherUser, "GopherUser");
CONSTANT(kSCPropNetProxiesHTTPSUser, "HTTPSUser");
CONSTANT(kSCPropNetProxiesHTTPUser, "HTTPUser");
CONSTANT(kSCPropNetProxiesRTSPUser, "RTSPUser");
CONSTANT(kSCPropNetProxiesSOCKSUser, "SOCKSUser");
