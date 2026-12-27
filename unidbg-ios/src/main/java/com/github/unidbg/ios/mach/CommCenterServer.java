package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * The older way to CommCenter, that of the functions whose names start with _CTServerConnection: a request names the group of a
 * property and the property itself, and the reply has the value under the same name.
 */
public final class CommCenterServer extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(CommCenterServer.class);

    public static final String SERVICE_NAME = "com.apple.commcenter.xpc";

    private final Telephony telephony;

    public CommCenterServer(Telephony telephony) {
        this.telephony = telephony;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        switch ((String) request.get("kRequest")) {
            case "kWhois": // names the client, without a reply
                return null;
            case "kSettingsModelGetProperty":
                if (request.containsKey("kSettingsModelCopySystemCapabilities")) {
                    return Collections.singletonMap("kSettingsModelSystemCapabilitiesDict", createCapabilities());
                }
                break;
            case "kRadioModuleGetProperty":
                if (request.containsKey("kRadioModuleFirmwareVersion")) {
                    Map<String, Object> reply = new HashMap<>();
                    reply.put("kRadioModuleValid", true);
                    reply.put("kRadioModuleFirmwareVersion", telephony.getFirmwareVersion());
                    return reply;
                }
                break;
            case "kPostponementGetStatus":
                return Collections.singletonMap("kPostponementInfoDictionary", Collections.singletonMap("kCTPostponementStatus", "kCTPostponementStatusActivated"));
            case "kSubscriberGetProperty":
            case "kSubscriberGetPublicProperty":
                if (request.containsKey("kSubscriberLastKnownMcc")) {
                    return Collections.singletonMap("kSubscriberLastKnownMcc", telephony.getMobileCountryCode());
                }
                if (request.containsKey("kSubscriberMnc")) {
                    return Collections.singletonMap("kSubscriberMnc", telephony.getMobileNetworkCode());
                }
                break;
        }
        log.warn("CommCenter has nothing for an unknown request: {}", request);
        return Collections.emptyMap();
    }

    private static Map<String, Object> createCapabilities() {
        Map<String, Object> capabilities = new HashMap<>();
        for (String name : new String[]{"apn", "call-forwarding", "call-waiting", "caller-id", "cell-broadcast", "lte-device", "sim", "sim-phonebook", "umts-device"}) {
            capabilities.put(name, true);
        }
        capabilities.put("c2k-device", false);
        capabilities.put("ota-activation", false);
        return capabilities;
    }

}
