package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.NSString;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;

/**
 * configd in its role for CaptiveNetwork of a firmware, behind CNCopySupportedInterfaces and CNCopyCurrentNetworkInfo. The
 * network is that of the stand-in of the framework.
 */
public final class CaptiveService implements MachService {

    private static final Logger log = LoggerFactory.getLogger(CaptiveService.class);

    public static final String SERVICE_NAME = "com.apple.networking.captivenetworksupport";

    private static final int COPY_INTERFACES = 28047712;
    private static final int COPY_CURRENT_NETWORK = 28047713;

    private static final String INTERFACE = "en0";

    private static final String NAME = "SSID", ADDRESS = "00:00:00:00:00:01";

    private static final int ENOENT = 2;

    @Override
    public MachMessage handle(MachMessage request) {
        switch (request.id) {
            case COPY_INTERFACES:
                return createReply(request, new NSArray(new NSString(INTERFACE)));
            case COPY_CURRENT_NETWORK: {
                String name = MachMessage.readString(request.getArguments());
                return INTERFACE.equals(name) ? createReply(request, describeNetwork()) : request.createReply(new byte[][]{{}}, 0, ENOENT);
            }
            default:
                log.warn("The service of CaptiveNetwork fails for an unknown request: {}", request);
                return request.createReply(Mach.MIG_BAD_ID);
        }
    }

    private static MachMessage createReply(MachMessage request, NSObject answer) {
        byte[] content = answer.toXMLPropertyList().getBytes(StandardCharsets.UTF_8);
        return request.createReply(new byte[][]{content}, content.length, 0);
    }

    private static NSDictionary describeNetwork() {
        NSDictionary network = new NSDictionary();
        network.put("SSID", NAME);
        network.put("SSIDDATA", new NSData(NAME.getBytes(StandardCharsets.UTF_8)));
        network.put("BSSID", ADDRESS);
        return network;
    }

}
