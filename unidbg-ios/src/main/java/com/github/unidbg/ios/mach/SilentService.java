package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * A daemon that an app is connected to for as long as it runs, as it ends without it. It has no news for the app.
 */
public final class SilentService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(SilentService.class);

    private final String name;

    public SilentService(String name) {
        this.name = name;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        log.debug("{} has no answer to {}", name, request);
        return null;
    }

}
