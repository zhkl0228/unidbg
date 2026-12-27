package com.github.unidbg.ios.mach;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * coreauthd, which LocalAuthentication of a firmware asks. It is that of a device with Touch ID, whose user agrees to
 * everything.
 */
public final class AuthenticationService extends NsXpcService {

    public static final String SERVICE_NAME = "com.apple.CoreAuthentication.daemon";

    private static final int NOT_INTERACTIVE = 1000; // an option, with which canEvaluatePolicy only asks
    private static final int FINGERS = 7; // in the result

    private static final String ERROR_DOMAIN = "com.apple.LocalAuthentication";
    private static final long NEEDS_INTERACTION = -1004; // which tells that it can be evaluated
    private static final int TOUCH_ID = 1; // a LABiometryType

    private static final byte[] FINGERS_HASH = new byte[32]; // is another one when the fingers are

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        return "connectToExistingContext:callback:reply:".equals(selector) ? Arrays.asList(export(this::invokeContext), null) : null;
    }

    private List<?> invokeContext(String selector, List<?> arguments) {
        if (!"evaluatePolicy:options:uiDelegate:reply:".equals(selector)) {
            return null;
        }
        Map<?, ?> options = (Map<?, ?>) arguments.get(1);
        if (((List<?>) options.get("NS.keys")).contains((long) NOT_INTERACTIVE)) {
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("BiometryType", TOUCH_ID);
            info.put("FingerDatabaseHash", FINGERS_HASH);
            return Arrays.asList(null, createError(ERROR_DOMAIN, NEEDS_INTERACTION, createDictionary(info)));
        }
        Map<Object, Object> result = new LinkedHashMap<>();
        result.put(FINGERS, FINGERS_HASH);
        return Arrays.asList(createDictionary(result), null);
    }

}
