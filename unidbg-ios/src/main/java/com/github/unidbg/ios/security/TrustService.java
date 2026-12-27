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

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        int operation = ((Long) request.get("operation")).intValue();
        switch (operation) {
            case EVALUATE:
                return new TrustEvaluation(request).evaluate("MissingIntermediate");
            case REPORT_ANALYTICS:
                return Collections.singletonMap("status", true);
            default:
                throw new UnsupportedOperationException("Unknown request for trustd: " + request);
        }
    }

}
