package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * backboardd in its role for the events of the hardware since iOS 18, of which there are none.
 */
public final class HidService extends BoardServer {

    private static final Logger log = LoggerFactory.getLogger(HidService.class);

    public static final String SERVICE_NAME = "com.apple.backboard.hid-services.xpc";

    @Override
    Map<String, Object> call(Map<String, Object> request) {
        String method = (String) request.get(METHOD);
        switch (method) {
            case "submitRuleChanges:": // which events the process wants to have, or others to get
            case "setObservingUsableKeyboardConnections:": // of keyboards that are connected, and there are none
            case "setObservesDeferringResolutions:": // since iOS 26, to hear which process gets the events
            case "setObservesDeferringChanges:": // the same since iOS 27
                return null;
            default:
                log.warn("backboardd has no answer to {}: {}", getService(request), request);
                return null;
        }
    }

}
