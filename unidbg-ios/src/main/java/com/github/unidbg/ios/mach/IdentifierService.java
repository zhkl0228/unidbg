package com.github.unidbg.ios.mach;

import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * The part of lsd that UIDevice and ASIdentifierManager of a firmware ask for the identifiers of the vendor and for advertising.
 * The values are those of the stand-ins of UIKit and AdSupport, and can be set before they are asked for.
 */
public final class IdentifierService extends NsXpcService {

    public static final String SERVICE_NAME = "com.apple.lsd.advertisingidentifiers";

    private static final int VENDOR = 0;
    private static final int ADVERTISING = 1;

    private UUID vendor = new UUID(0, 0);
    private UUID advertising = UUID.fromString("00000000-1111-0000-1111-000000000000");

    public void setIdentifierForVendor(UUID vendor) {
        this.vendor = vendor;
    }

    public void setAdvertisingIdentifier(UUID advertising) {
        this.advertising = advertising;
    }

    /**
     * @return the text that lsd has for it before iOS 10
     */
    String getIdentifierForVendor() {
        return toText(vendor);
    }

    String getAdvertisingIdentifier() {
        return toText(advertising);
    }

    private static String toText(UUID uuid) {
        return uuid.toString().toUpperCase(Locale.ROOT);
    }

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        if (!"getIdentifierOfType:completionHandler:".equals(selector)) {
            return null;
        }
        switch (((Long) arguments.get(0)).intValue()) {
            case VENDOR:
                return Collections.singletonList(createUUID(vendor));
            case ADVERTISING:
                return Collections.singletonList(createUUID(advertising));
            default:
                return null;
        }
    }

    private static Map<String, Object> createUUID(UUID uuid) {
        Map<String, Object> object = createObject("NSUUID");
        object.put("NS.uuidbytes", ByteBuffer.allocate(16).putLong(uuid.getMostSignificantBits()).putLong(uuid.getLeastSignificantBits()).array());
        return object;
    }

}
