package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.github.unidbg.ios.iokit.Registry;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.codec.digest.DigestUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The daemon of MobileGestalt, which the library of a firmware asks for what a process in a sandbox cannot find out by itself.
 * What identifies the device is only for a process with an entitlement for it.
 */
public final class GestaltService extends NsXpcService {

    private static final Logger log = LoggerFactory.getLogger(GestaltService.class);

    public static final String SERVICE_NAME = "com.apple.mobilegestalt.xpc";

    private static final String ALLOWED_KEYS = "com.apple.private.MobileGestalt.AllowedProtectedKeys";

    private static final int NO_ACCESS = 9;

    private static final String SCREEN = "oBbtJ8x+s1q0OkaiocPuog"; // a hash, behind the questions like main-screen-width

    private static final String DEVICE = "IODeviceTree:/", CHOSEN = "IODeviceTree:/chosen";

    private final Supplier<Registry> registry;
    private final Set<String> allowedHashes = new HashSet<>();

    /**
     * By the hashes of the questions.
     */
    private final Map<String, Supplier<Object>> answers = new HashMap<>();
    private final Map<String, Supplier<Object>> protectedAnswers = new HashMap<>();

    /**
     * @param entitlements of the process
     */
    public GestaltService(NSDictionary entitlements, Supplier<Registry> registry, Telephony telephony) {
        this.registry = registry;
        NSArray keys = (NSArray) entitlements.get(ALLOWED_KEYS);
        if (keys != null) {
            for (NSObject key : keys.getArray()) {
                allowedHashes.add(hash(key.toString()));
                allowedHashes.add(key.toString()); // which can be a hash as well
            }
        }

        answers.put(hash("PasswordConfigured"), () -> true);
        answers.put(hash("PasswordProtected"), () -> false); // it is unlocked
        answers.put(hash("bluetooth"), () -> true);
        answers.put(hash("wapi"), () -> true); // of the devices for China
        answers.put(hash("arkit"), () -> false); // which needs an A9
        answers.put(hash("HasIcefall"), () -> false);

        answers.put(SCREEN, GestaltService::getScreen);

        protectedAnswers.put(hash("SerialNumber"), this::getSerialNumber);
        protectedAnswers.put(hash("MLBSerialNumber"), () -> getProperty(DEVICE, "mlb-serial-number"));
        protectedAnswers.put(hash("UniqueChipID"), this::getChipId);
        protectedAnswers.put(hash("DieId"), () -> getNumber("die-id"));
        protectedAnswers.put(hash("UniqueDeviceID"), () -> Hex.encodeHexString(getDeviceId()));
        protectedAnswers.put(hash("UniqueDeviceIDData"), this::getDeviceId);
        protectedAnswers.put(hash("WifiAddress"), () -> toText(getWifiAddress()));
        protectedAnswers.put(hash("WifiAddressData"), this::getWifiAddress);
        protectedAnswers.put(hash("BluetoothAddress"), () -> toText(getBluetoothAddress()));
        protectedAnswers.put(hash("BluetoothAddressData"), this::getBluetoothAddress);
        protectedAnswers.put(hash("InternationalMobileEquipmentIdentity"), () -> CommCenterService.getImei(registry.get()));
        protectedAnswers.put(hash("IntegratedCircuitCardIdentifier"), telephony::getIccid);
        protectedAnswers.put(hash("MobileEquipmentIdentifier"), () -> null); // only a phone for CDMA has it
    }

    /**
     * @return what most callers ask in place of the name of a question
     */
    private static String hash(String question) {
        return Base64.getEncoder().withoutPadding().encodeToString(DigestUtils.md5("MGCopyAnswer" + question));
    }

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        if (!"getServerAnswerForQuestion:reply:".equals(selector)) {
            return null;
        }
        Map<String, Object> reply = new HashMap<>();
        reply.put("error", 0);
        String question = (String) arguments.get(0), hash = isKnown(question) ? question : hash(question);
        if (answers.containsKey(hash)) {
            putAnswer(reply, answers.get(hash));
        } else if (!allowedHashes.contains(hash)) {
            log.info("MobileGestalt refuses to answer {}", question);
            reply.put("error", NO_ACCESS);
        } else if (protectedAnswers.containsKey(hash)) {
            putAnswer(reply, protectedAnswers.get(hash));
        } else {
            log.info("MobileGestalt has no answer to {}", question);
        }
        return Collections.singletonList(createDictionary(reply));
    }

    private boolean isKnown(String hash) {
        return answers.containsKey(hash) || protectedAnswers.containsKey(hash);
    }

    private static void putAnswer(Map<String, Object> reply, Supplier<Object> supplier) {
        Object answer = supplier.get();
        if (answer != null) {
            reply.put("answer", answer);
        }
    }

    private Object getProperty(String path, String name) {
        return registry.get().findPath(path).getProperty(name).toJavaObject();
    }

    private static byte[] getScreen() {
        return MachMessage.allocate(24).putInt(Screen.WIDTH).putInt(Screen.HEIGHT).putInt(Screen.DOTS_PER_INCH)
                .putFloat(Screen.SCALE).putInt(0).putInt(5).array(); // with the orientation and the class
    }

    private Object getSerialNumber() {
        return getProperty(DEVICE, "IOPlatformSerialNumber");
    }

    private long getNumber(String name) {
        return ByteBuffer.wrap((byte[]) getProperty(CHOSEN, name)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private long getChipId() {
        return getNumber("unique-chip-id");
    }

    private byte[] getWifiAddress() {
        return (byte[]) getProperty(CHOSEN, "mac-address-wifi0");
    }

    private byte[] getBluetoothAddress() {
        return (byte[]) getProperty(CHOSEN, "mac-address-bluetooth0");
    }

    private static String toText(byte[] address) {
        StringBuilder builder = new StringBuilder();
        for (byte b : address) {
            builder.append(builder.length() == 0 ? "" : ":").append(Hex.encodeHexString(new byte[]{b}));
        }
        return builder.toString();
    }

    private byte[] getDeviceId() {
        return DigestUtils.sha1(getSerialNumber() + Long.toString(getChipId()) + toText(getWifiAddress()) + toText(getBluetoothAddress()));
    }

}
