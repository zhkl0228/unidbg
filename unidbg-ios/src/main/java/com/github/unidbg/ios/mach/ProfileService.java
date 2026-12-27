package com.github.unidbg.ios.mach;

import java.util.Collections;
import java.util.List;

/**
 * profiled, which has the configuration profiles that an organization installs. There are none,
 * but its client tries to connect until it can.
 */
public final class ProfileService extends NsXpcService {

    public static final String SERVICE_NAME = "com.apple.managedconfiguration.profiled.public";

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        return "checkInWithCompletion:".equals(selector) ? Collections.singletonList(null) : null; // without an error
    }

}
