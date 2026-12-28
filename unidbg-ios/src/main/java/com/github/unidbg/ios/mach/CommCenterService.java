package com.github.unidbg.ios.mach;

import com.dd.plist.NSData;
import com.github.unidbg.ios.iokit.Registry;
import com.github.unidbg.ios.iokit.RegistryEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * CommCenter, which CoreTelephony asks about the SIM and the network of the phone.
 */
public final class CommCenterService extends NsXpcService {

    private static final Logger log = LoggerFactory.getLogger(CommCenterService.class);

    public static final String SERVICE_NAME = "com.apple.commcenter.coretelephony.xpc";

    private static final long CELLULAR = 1; // the domain of the SIM cards
    private static final long FIRST_SIM = 1;

    /**
     * The numbers of the technologies, which start with 1. There are no names for those between.
     */
    private static final List<String> TECHNOLOGIES = Arrays.asList("CTRadioAccessTechnologyGPRS", "CTRadioAccessTechnologyEdge",
            "CTRadioAccessTechnologyWCDMA", "CTRadioAccessTechnologyHSDPA", "CTRadioAccessTechnologyHSUPA", null, null, null, null,
            "CTRadioAccessTechnologyCDMA1x", "CTRadioAccessTechnologyCDMAEVDORev0", "CTRadioAccessTechnologyCDMAEVDORevA",
            "CTRadioAccessTechnologyeHRPD", "CTRadioAccessTechnologyLTE", "CTRadioAccessTechnologyCDMAEVDORevB",
            "CTRadioAccessTechnologyNRNSA", "CTRadioAccessTechnologyNR");

    private static final int SIGNAL_BARS = 4; // of 4

    private final Telephony telephony;
    private final Supplier<Registry> registry;

    public CommCenterService(Telephony telephony, Supplier<Registry> registry) {
        this.telephony = telephony;
        this.registry = registry;
    }

    /**
     * @return what the device tree has, with zeros after it, null for a device without a baseband
     */
    static String getImei(Registry registry) {
        RegistryEntry baseband = registry.findPath("IODeviceTree:/baseband");
        if (baseband == null) {
            return null;
        }
        String imei = new String(((NSData) baseband.getProperty("device-imei")).bytes(), StandardCharsets.US_ASCII);
        return imei.substring(0, imei.indexOf('\0'));
    }

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        switch (selector) {
            case "registerForNotifications:completion:": // about changes, of which there are none
                return Collections.singletonList(null);
            case "getDescriptorsForDomain:completion:":
                return (Long) arguments.get(0) == CELLULAR ? withoutError(createDescriptors()) : null;
            case "copyCarrierBundleValue:key:bundleType:completion:":
                return withoutError(getBundleValue((String) arguments.get(1)));
            case "copyMobileSubscriberCountryCode:completion:":
                return withoutError(telephony.getMobileCountryCode());
            case "copyMobileSubscriberIsoCountryCode:completion:":
                return withoutError(telephony.getIsoCountryCode());
            case "copyMobileSubscriberNetworkCode:completion:":
                return withoutError(telephony.getMobileNetworkCode());
            case "getDataMode:completion:":
                return withoutError(telephony.getRadioAccessTechnology() == null ? null : getDataMode());
            case "getDataStatus:completion:": // since iOS 15
                return withoutError(createDataStatus());
            case "getCurrentRat:completion:": // since iOS 14
                return withoutError(telephony.getRadioAccessTechnology());
            case "getPublicSignalStrength:completion:":
                return withoutError(createSignalStrength());
            case "getUserAuthToken:completion:": // for CTSubscriber
                return withoutError(null);
            case "getSIMTrayStatus:":
                return withoutError("kCTSIMSupportSIMTrayInsertedWithSIM");
            case "sendRequest:completionHandler:": // since iOS 18 in the place of some of the methods
                return answerRequest((Map<?, ?>) arguments.get(0));
            case "copyMobileEquipmentInfo:":
                return withoutError(createEquipmentInfo());
            default:
                return null;
        }
    }

    private List<?> answerRequest(Map<?, ?> request) {
        switch ((String) request.get(BinaryPlist16.CLASS)) {
            case "CTXPCMobileSubscriberCountryCodeRequest":
                return withoutError(createSimResponse(telephony.getMobileCountryCode()));
            case "CTXPCMobileSubscriberNetworkCodeRequest":
                return withoutError(createSimResponse(telephony.getMobileNetworkCode()));
            case "CTXPCConvertCountryCodeToISORequest":
                List<?> codes = (List<?>) ((Map<?, ?>) request.get("namedArguments")).get("NS.objects");
                return codes.equals(Collections.singletonList(telephony.getMobileCountryCode())) ? withoutError(createSimResponse(telephony.getIsoCountryCode())) : null;
            default:
                return null;
        }
    }

    private static Map<String, Object> createSimResponse(String result) {
        if (result == null) {
            return null;
        }
        Map<String, Object> response = createObject("CTXPCSimCommonResultResponse");
        response.put("namedArguments", createDictionary(Collections.singletonMap("result", result)));
        return response;
    }

    private static List<?> withoutError(Object value) {
        return Arrays.asList(value, null);
    }

    /**
     * @return 0 without a connection
     */
    private int getDataMode() {
        String technology = telephony.getRadioAccessTechnology();
        return technology == null ? 0 : TECHNOLOGIES.indexOf(technology) + 1;
    }

    private static final int ATTACHED = 1, IN_HOME_COUNTRY = 1 << 2, CELLULAR_DATA_POSSIBLE = 1 << 4, DATA_SIM = 1 << 6;

    private Map<String, Object> createDataStatus() {
        int mode = getDataMode();
        Map<String, Object> status = createObject("CTDataStatus");
        status.put("DataStatusFlags", mode == 0 ? DATA_SIM : ATTACHED | IN_HOME_COUNTRY | CELLULAR_DATA_POSSIBLE | DATA_SIM);
        status.put("dataMode", mode);
        return status;
    }

    private static Map<String, Object> createDescriptors() {
        Map<String, Object> descriptor = createObject("CTServiceDescriptor");
        descriptor.put("domain", CELLULAR);
        descriptor.put("instance", FIRST_SIM);
        Map<String, Object> container = createObject("CTServiceDescriptorContainer");
        container.put("descriptors", createArray(descriptor));
        return container;
    }

    private static Map<String, Object> createSignalStrength() {
        Map<String, Object> strength = createObject("CTSignalStrengthInfo");
        for (String key : Arrays.asList("bars", "display_bars", "max_display_bars")) {
            strength.put(key, SIGNAL_BARS);
        }
        return strength;
    }

    private Map<String, Object> createEquipmentInfo() {
        Map<String, Object> info = createObject("CTMobileEquipmentInfo");
        info.put("slotId", FIRST_SIM);
        info.put("IMEI", getImei(registry.get()));
        info.put("ICCID", telephony.getIccid());
        Map<String, Object> list = createObject("CTMobileEquipmentInfoList");
        list.put("meInfoList", createArray(info));
        return list;
    }

    private Object getBundleValue(String key) {
        switch (key) {
            case "CarrierName":
                return telephony.getCarrierName();
            case "AllowsVoIP":
                return telephony.isAllowsVoip();
            default:
                log.info("The carrier bundle has no {}", key);
                return null;
        }
    }

}
