package com.github.unidbg.ios.mach;

/**
 * A message cannot be sent.
 */
final class MachException extends Exception {

    final int result;

    /**
     * @param result the MACH_SEND_* that the call returns
     */
    MachException(int result) {
        super("result=0x" + Integer.toHexString(result), null, false, false);
        this.result = result;
    }

}
