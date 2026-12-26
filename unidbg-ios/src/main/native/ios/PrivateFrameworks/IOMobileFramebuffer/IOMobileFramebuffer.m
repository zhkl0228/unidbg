#import <CoreGraphics/CGGeometry.h>
#import "../../Frameworks/cf_object.h"

// The screen of an iPhone 5s, as far as MobileGestalt asks for it

static DEFINE_TYPE(getDisplayType, "IOMobileFramebuffer")

int IOMobileFramebufferGetMainDisplay(CFTypeRef *display) {
  *display = createObject(NULL, getDisplayType(), sizeof(CFRuntimeBase));
  return 0;
}

/** In pixels. */
int IOMobileFramebufferGetDisplaySize(CFTypeRef display, CGSize *size) {
  *size = CGSizeMake(640, 1136);
  return 0;
}

/** The dots per inch. */
int IOMobileFramebufferGetDotPitch(CFTypeRef display, int *pitch) {
  *pitch = 326;
  return 0;
}
