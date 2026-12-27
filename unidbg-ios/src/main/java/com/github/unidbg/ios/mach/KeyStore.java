package com.github.unidbg.ios.mach;

import com.github.unidbg.ios.iokit.IOReturn;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;

/**
 * The connection of MobileKeyBag to the driver AppleKeyStore, which knows whether the device is locked. Without one the first who asks
 * waits half a minute for the driver. The device has a passcode, and it is unlocked.
 */
final class KeyStore extends IOKitServer.KernelObject implements IOReturn, Mach {

    private static final Logger log = LoggerFactory.getLogger(KeyStore.class);

    static final String DRIVER = "AppleKeyStore";

    private static final int OPEN = 0, GET_LOCK_STATE = 7, GET_DEVICE_STATE = 17, GET_EXTENDED_DEVICE_STATE = 35;

    private static final int UNLOCKED = 0; // of a device
    private static final int KEYS_UNLOCKED_SINCE_BOOT = 0x4; // of the keys: 1 is locked, 2 without a passcode

    private static final int STATE_SIZE = 42; // of the structure that iOS 9 takes

    KeyStore() {
        super(Collections.singletonList("AppleKeyStoreUserClient"));
    }

    @Override
    MachMessage handleOther(MachMessage request) {
        switch (request.id) {
            case 2816: // io_service_close
                return request.createReply(KERN_SUCCESS);
            case 2865: // io_connect_method
                return call(request);
            default:
                throw IOKitServer.createException(request, "the key store");
        }
    }

    private MachMessage call(MachMessage request) {
        ByteBuffer arguments = request.getArguments();
        int selector = arguments.getInt();
        long[] numbers = new long[arguments.getInt()];
        for (int i = 0; i < numbers.length; i++) {
            numbers[i] = arguments.getLong();
        }
        byte[] input = IOKitServer.readData(arguments);
        arguments.getLong(); // memory of the caller with a large input
        arguments.getLong();
        int maxSize = arguments.getInt(), maxNumbers = arguments.getInt();
        log.debug("call selector={}, numbers={}, input={}, maxSize={}, maxNumbers={}", selector, numbers, input, maxSize, maxNumbers);
        switch (selector) {
            case OPEN:
                return createReply(request, new byte[0]);
            case GET_LOCK_STATE:
                return createReply(request, new byte[0], KEYS_UNLOCKED_SINCE_BOOT);
            case GET_DEVICE_STATE:
            case GET_EXTENDED_DEVICE_STATE:
                if (maxNumbers == 1) { // before iOS 9
                    return createReply(request, new byte[0], UNLOCKED);
                }
                return createReply(request, maxSize == STATE_SIZE ? MachMessage.allocate(STATE_SIZE).putInt(UNLOCKED).putInt(KEYS_UNLOCKED_SINCE_BOOT).array() : createState());
            default:
                log.warn("The key store does not know the call {}, numbers={}, input={}, maxSize={}, maxNumbers={}", selector, numbers, Arrays.toString(input), maxSize, maxNumbers);
                return request.createReply(kIOReturnUnsupported);
        }
    }

    private static MachMessage createReply(MachMessage request, byte[] output, long... numbers) {
        int size = IOKitServer.align(output.length);
        ByteBuffer body = MachMessage.putNdr(MachMessage.allocate(MachMessage.NDR_SIZE + 12 + size + numbers.length * 8 + 8)).putInt(KERN_SUCCESS);
        body.putInt(output.length).put(Arrays.copyOf(output, size)).putInt(numbers.length);
        for (long number : numbers) {
            body.putLong(number);
        }
        body.putLong(0); // the size of an output in memory
        return request.createReply(false, body.array(), Collections.emptyList());
    }

    /**
     * Since iOS 10 it is a dictionary in DER: a set of sequences with a string and a number. What is not in it counts as 0.
     */
    private static byte[] createState() {
        ByteArrayOutputStream entries = new ByteArrayOutputStream();
        putEntry(entries, "ss", UNLOCKED);
        putEntry(entries, "sls", KEYS_UNLOCKED_SINCE_BOOT);
        for (String name : new String[]{"sb", "sfa", "sgs", "sas", "sgpe", "srcd"}) { // for a passcode that was wrong, and assertions
            putEntry(entries, name, 0);
        }
        return tag(0x31, entries.toByteArray());
    }

    private static void putEntry(ByteArrayOutputStream entries, String name, int number) {
        ByteArrayOutputStream entry = new ByteArrayOutputStream();
        put(entry, tag(0x0c, name.getBytes(StandardCharsets.UTF_8)));
        put(entry, tag(0x02, (byte) number));
        put(entries, tag(0x30, entry.toByteArray()));
    }

    private static void put(ByteArrayOutputStream out, byte[] bytes) {
        out.write(bytes, 0, bytes.length);
    }

    private static byte[] tag(int tag, byte... content) {
        return ByteBuffer.allocate(content.length + 2).put((byte) tag).put((byte) content.length).put(content).array(); // all are short
    }

}
