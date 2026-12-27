package com.github.unidbg.ios.iokit;

/**
 * What the calls of IOKit answer besides KERN_SUCCESS.
 */
public interface IOReturn {

    int kIOReturnNoResources = 0xe00002be;
    int kIOReturnIPCError = 0xe00002bf;
    int kIOReturnNoDevice = 0xe00002c0;
    int kIOReturnBadArgument = 0xe00002c2;
    int kIOReturnUnsupported = 0xe00002c7;
    int kIOReturnNotFound = 0xe00002f0;

}
