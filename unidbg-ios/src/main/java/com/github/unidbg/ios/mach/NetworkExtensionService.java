package com.github.unidbg.ios.mach;

import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * nehelper, which CNCopyCurrentNetworkInfo asks since iOS 13. An app has to have the entitlement, and is told the name of the
 * network only if the user lets it have the location too, which nobody has asked for yet, see {@link LocationService}.
 */
public final class NetworkExtensionService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(NetworkExtensionService.class);

    public static final String SERVICE_NAME = "com.apple.nehelper";

    private static final String CLASS_ID = "delegate-class-id";
    private static final long WIFI_INFO = 10;

    private static final String ENTITLEMENT = "com.apple.developer.networking.wifi-info";
    private static final String PRIVATE_ENTITLEMENT = "com.apple.captive.private"; // of the system itself

    private static final int IOS_12 = 0xc0000, IOS_13 = 0xd0000;

    private static final long EPERM = 1, ENOTSUP = 45;

    private final NSDictionary entitlements;
    private final int sdkVersion;

    /**
     * @param entitlements of the process
     * @param sdkVersion   that the process was built with, which up to iOS 14 the request has as well
     */
    public NetworkExtensionService(NSDictionary entitlements, int sdkVersion) {
        this.entitlements = entitlements;
        this.sdkVersion = sdkVersion;
    }

    private boolean isEntitled(String name) {
        NSNumber value = (NSNumber) entitlements.get(name);
        return value != null && value.boolValue();
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        if (!Long.valueOf(WIFI_INFO).equals(request.get(CLASS_ID))) {
            log.warn("nehelper fails for an unknown request: {}", request);
            return createReply(ENOTSUP);
        }
        if (!CaptiveService.INTERFACE.equals(request.get("interface-name"))) {
            return createReply(0); // it is in no network
        }
        if (isEntitled(PRIVATE_ENTITLEMENT)) {
            return describeNetwork(CaptiveService.NAME, CaptiveService.ADDRESS);
        }
        if (sdkVersion >= IOS_12 && !isEntitled(ENTITLEMENT) || sdkVersion >= IOS_13) {
            return createReply(EPERM);
        }
        return describeNetwork("Wi-Fi", "00:00:00:00:00:00"); // what older apps get in place of the network
    }

    private static Map<String, Object> createReply(long error) {
        Map<String, Object> reply = new HashMap<>();
        reply.put("result-code", error);
        return reply;
    }

    private static Map<String, Object> describeNetwork(String name, String address) {
        Map<String, Object> network = new HashMap<>();
        network.put("SSID", name);
        network.put("SSIDDATA", name.getBytes(StandardCharsets.UTF_8));
        network.put("BSSID", address);
        Map<String, Object> reply = createReply(0);
        reply.put("result-data", network);
        return reply;
    }

}
