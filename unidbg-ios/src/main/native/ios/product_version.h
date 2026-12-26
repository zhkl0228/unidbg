#import <Foundation/Foundation.h>
#import <sys/sysctl.h>

/** The version of iOS that MachOLoader.setSystemVersion() sets, such as "16.6". */
static inline NSString *productVersion(void) {
  char version[32];
  size_t length = sizeof(version);
  sysctlbyname("kern.osproductversion", version, &length, NULL, 0);
  return [NSString stringWithUTF8String:version];
}
