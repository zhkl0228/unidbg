package com.github.unidbg.ios.mach;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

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

    private final int systemVersion;

    public AuthenticationService(int systemVersion) {
        this.systemVersion = systemVersion;
    }

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        switch (selector) {
            case "connectToContext:uiDelegate:callback:reply:": // up to iOS 9
                return Arrays.asList(export(this::invokeContext), null, null); // the second would have an ACMContext for the keychain
            case "connectToExistingContext:callback:reply:":
                return systemVersion < 13 ? Arrays.asList(export(this::invokeContext), null)
                        : Arrays.asList(export(this::invokeContext), createUUID(UUID.randomUUID()), null);
            case "connectToExistingContext:callback:clientId:reply:": // since iOS 16
            case "connectToExistingContext:callback:clientId:flags:reply:": // since iOS 26
                UUID uuid = UUID.randomUUID();
                return Arrays.asList(export(this::invokeContext), createUUID(uuid), uuid.toString(), null); // the text is only for the description of the context
            default:
                return null;
        }
    }

    private List<?> invokeContext(String selector, List<?> arguments) {
        switch (selector) {
            case "evaluatePolicy:options:reply:": // up to iOS 9
            case "evaluatePolicy:options:uiDelegate:reply:":
                return evaluatePolicy(arguments);
            default:
                return null;
        }
    }

    private List<?> evaluatePolicy(List<?> arguments) {
        Map<?, ?> options = (Map<?, ?>) arguments.get(1);
        if (((List<?>) options.get("NS.keys")).contains((long) NOT_INTERACTIVE)) {
            Map<String, Object> info = new LinkedHashMap<>();
            if (tellsFingers()) {
                info.put("BiometryType", TOUCH_ID);
                info.put(systemVersion < 13 ? "FingerDatabaseHash" : "BiometryDatabaseHash", FINGERS_HASH);
            }
            return Arrays.asList(null, createError(ERROR_DOMAIN, NEEDS_INTERACTION, createDictionary(info)));
        }
        Map<Object, Object> result = new LinkedHashMap<>();
        if (tellsFingers()) {
            result.put(FINGERS, FINGERS_HASH);
        }
        return Arrays.asList(createDictionary(result), null);
    }

    /**
     * iOS 8 takes no data in the result.
     */
    private boolean tellsFingers() {
        return systemVersion >= 9;
    }

}
