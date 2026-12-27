package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * What CTCellularData asks: whether the user lets the app use the network of the phone, which is what the settings have for
 * each app. It is allowed here.
 */
public final class CellularPolicyService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(CellularPolicyService.class);

    public static final String SERVICE_NAME = "com.apple.commcenter.cupolicy.xpc";

    private static final String REGISTER = "kRegisterCUPolicyClient";
    private static final String POLICIES = "kDataUsagePolicies";

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        switch ((String) request.get("kRequest")) {
            case REGISTER:
                return null;
            case "kCUGetNetworkAccessPolicies":
                return Collections.singletonMap(POLICIES, createPolicies());
            default:
                log.warn("CommCenter has no policy for an unknown request: {}", request);
                return Collections.emptyMap();
        }
    }

    /**
     * A new client is told at once, and nothing changes after that.
     */
    @Override
    protected Map<String, Object> createEvent(Map<String, Object> request) {
        if (!REGISTER.equals(request.get("kRequest"))) {
            return null;
        }
        Map<String, Object> event = new HashMap<>();
        event.put("kDataUsagePolicyNotification", true);
        event.put(POLICIES, createPolicies());
        return event;
    }

    private static List<?> createPolicies() {
        Map<String, Object> policy = new HashMap<>();
        for (String key : Arrays.asList("kCUPolicyKeyDataAllowed", "kCUPolicyKeyWiFiAllowed", "kCUPolicyFirstNetworkUseFlowPerformed")) {
            policy.put(key, true);
        }
        return Collections.singletonList(policy);
    }

}
