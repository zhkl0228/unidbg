package com.github.unidbg.ios.security;

/**
 * What a request on the keychain fails with.
 */
final class KeychainException extends Exception {

    static final int errSecInteractionNotAllowed = -25308;
    static final int errSecParam = -50;
    static final int errSecNoAccessForItem = -25243;
    static final int errSecDuplicateItem = -25299;
    static final int errSecItemNotFound = -25300;

    final String domain;
    final long code;

    KeychainException(String domain, long code, String message) {
        super("The operation couldn\u2019t be completed. (" + message + ')');
        this.domain = domain;
        this.code = code;
    }

    KeychainException(int status, String message) {
        this("NSOSStatusErrorDomain", status, "OSStatus error " + status + " - " + message);
    }

}
