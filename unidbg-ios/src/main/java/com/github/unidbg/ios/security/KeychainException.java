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
    static final int errSecMissingEntitlement = -34018;

    private static final String OS_STATUS_DOMAIN = "NSOSStatusErrorDomain";

    final String domain;
    final long code;

    /**
     * @param message what securityd says of it, without the domain and the code
     */
    KeychainException(String domain, long code, String message) {
        super(message);
        this.domain = domain;
        this.code = code;
    }

    KeychainException(int status, String message) {
        this(OS_STATUS_DOMAIN, status, message);
    }

    /**
     * @return the text that the securityd of iOS 7.1 sends, where that of iOS 12 sends the message in a dictionary
     */
    String getDescription() {
        return "The operation couldn\u2019t be completed. (" + (domain.equals(OS_STATUS_DOMAIN) ? "OSStatus" : domain) + " error " + code + " - " + getMessage() + ')';
    }

}
