package com.github.unidbg.ios.security;

import com.github.unidbg.ios.mach.XpcService;

import java.util.Collections;
import java.util.Map;

/**
 * trustd, which decides which certificates are trusted since iOS 8: before that it is up to securityd.
 */
public final class TrustService extends XpcService {

    public static final String SERVICE_NAME = "com.apple.trustd";

    static final int EVALUATE = 8;
    private static final int REPORT_ANALYTICS = 134; // how a connection with TLS went
    private static final int REPORT_ANALYTICS_11 = 125; // before iOS 12
    private static final int REPORT_ANALYTICS_MAC = 113;
    private static final int GET_EXCEPTION_RESET_COUNT_MAC = 118;

    private final int reportAnalytics;
    private final boolean mac;

    /**
     * @param systemVersion the major version of the libraries
     * @param mac whether they are those of macOS
     */
    public TrustService(int systemVersion, boolean mac) {
        this.mac = mac;
        this.reportAnalytics = mac ? REPORT_ANALYTICS_MAC : systemVersion < 12 ? REPORT_ANALYTICS_11 : REPORT_ANALYTICS;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        int operation = ((Long) request.get("operation")).intValue();
        if (operation == EVALUATE) {
            return new TrustEvaluation(request).evaluate("MissingIntermediate");
        }
        if (operation == reportAnalytics) {
            return Collections.singletonMap("status", true);
        }
        if (mac && operation == GET_EXCEPTION_RESET_COUNT_MAC) {
            return Collections.singletonMap("status", 0L); // nobody has taken back what the user let through
        }
        throw new UnsupportedOperationException("Unknown request for trustd: " + request);
    }

}
