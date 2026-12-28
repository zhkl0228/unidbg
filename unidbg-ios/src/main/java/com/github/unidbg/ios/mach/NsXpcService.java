package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * A daemon that is asked through an NSXPCConnection: a request is the invocation of a method, and the reply that of the block
 * which the method has as its last argument.
 */
public abstract class NsXpcService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(NsXpcService.class);

    private static final String ROOT = "root"; // the invocation
    private static final String PROXY_NUMBER = "proxynum";
    private static final String FLAGS = "f";
    private static final String REPLY_TYPES = "replysig";

    private static final Set<String> KEYS = new HashSet<>(Arrays.asList("expectsReply", FLAGS, ROOT, PROXY_NUMBER, REPLY_TYPES, "sequence"));

    /*
     * How iOS 7 calls them. A request wants no reply there, which is a message of its own with the same sequence.
     */
    private static final String OLDER_SEQUENCE = "s";
    private static final String OLDER_CONTENT = "d"; // a dictionary with only the invocation
    private static final String OLDER_ROOT = "r";
    private static final String OLDER_PROXY_NUMBER = "n";
    private static final String OLDER_REPLY_TYPES = "g";
    private static final String OLDER_REPLY = "r"; // that it is one

    private static final Set<String> OLDER_KEYS = new HashSet<>(Arrays.asList(OLDER_SEQUENCE, OLDER_CONTENT, OLDER_PROXY_NUMBER, OLDER_REPLY_TYPES));

    private static final long EXPORTED_OBJECT = 1;

    private static final long DESIST = 13; // the flags of the message about a proxy that the client has given up

    /**
     * An object of the daemon that a method has given to the client.
     */
    interface Methods {

        /**
         * @see NsXpcService#invoke
         */
        List<?> invoke(String selector, List<?> arguments);

    }

    private final Map<Long, Methods> objects = new HashMap<>(); // by the numbers of their proxies
    private long lastNumber = EXPORTED_OBJECT;

    /**
     * @return what stands for the object in a reply, which has the client call its methods
     */
    final Map<String, Object> export(Methods object) {
        long number = ++lastNumber;
        objects.put(number, object);
        Map<String, Object> proxy = createObject("_NSXPCDistantObject");
        proxy.put("pn", number);
        proxy.put("ex", true);
        return proxy;
    }

    private static final String CALLER = "v@?"; // what the types of a block start with: it returns nothing, and is its own first argument
    private static final String ERROR = "\"NSError\"";
    private static final long ENOTSUP = 45;

    @Override
    protected final Map<String, Object> answer(Map<String, Object> request) {
        if (request.containsKey(OLDER_CONTENT)) {
            return null;
        }
        if (!KEYS.containsAll(request.keySet())) {
            throw new UnsupportedOperationException("Unknown request: " + request);
        }
        byte[] reply = invoke((byte[]) request.get(ROOT), (Long) request.get(PROXY_NUMBER), (String) request.get(REPLY_TYPES));
        return reply == null ? null : Collections.singletonMap(ROOT, reply);
    }

    @Override
    protected final void handleNotification(Map<String, Object> notification) {
        long number = (Long) notification.get(PROXY_NUMBER);
        if (!notification.equals(getDesist(number))) {
            super.handleNotification(notification);
        }
        objects.remove(number);
    }

    private static Map<String, Object> getDesist(long number) {
        Map<String, Object> message = new HashMap<>();
        message.put(FLAGS, DESIST);
        message.put(PROXY_NUMBER, number);
        return message;
    }

    @Override
    protected final List<Map<String, Object>> createEvents(Map<String, Object> request) {
        Map<?, ?> content = (Map<?, ?>) request.get(OLDER_CONTENT);
        if (content == null) {
            return Collections.emptyList();
        }
        if (!OLDER_KEYS.containsAll(request.keySet()) || !content.keySet().equals(Collections.singleton(OLDER_ROOT))) {
            throw new UnsupportedOperationException("Unknown request: " + request);
        }
        byte[] reply = invoke((byte[]) content.get(OLDER_ROOT), (Long) request.get(OLDER_PROXY_NUMBER), (String) request.get(OLDER_REPLY_TYPES));
        if (reply == null) {
            return Collections.emptyList();
        }
        Map<String, Object> message = new LinkedHashMap<>();
        message.put(OLDER_CONTENT, Collections.singletonMap(OLDER_ROOT, reply));
        message.put(OLDER_SEQUENCE, new XpcDictionary.Unsigned((Long) request.get(OLDER_SEQUENCE)));
        message.put(OLDER_REPLY, true);
        return Collections.singletonList(message);
    }

    /**
     * @param types those of the block for the reply, null when the method has none
     * @return the invocation of the block, null without one
     */
    private byte[] invoke(byte[] data, long number, String types) {
        Invocation invocation = Invocation.read(data);
        Methods object = number == EXPORTED_OBJECT ? this::invoke : objects.get(number);
        if (object == null) {
            throw new UnsupportedOperationException("Unknown object " + number + " for " + invocation);
        }
        List<?> reply = object.invoke(invocation.selector, invocation.arguments);
        log.debug("invoke number={}, invocation={}, types={}, reply={}", number, invocation, types, reply);
        if (reply == null) {
            log.warn("{} fails for an unknown method: {}, reply={}", getClass().getSimpleName(), invocation, types);
        }
        if (types == null) {
            return null;
        }
        String block = withoutOffsets(types);
        List<?> failure = createFailure(block);
        if (reply != null && reply.size() != failure.size()) { // Foundation gives up without a reason
            throw new IllegalStateException(getClass().getSimpleName() + " gives " + reply.size() + " arguments for " + types + ": " + invocation + ", reply=" + reply);
        }
        return invocation.createReply(block, reply == null ? failure : reply);
    }

    /**
     * @param arguments the block for the reply is null among them; for the kinds see {@link BinaryPlist16#read(byte[])}
     * @return the arguments for the block, null for a method that is unknown
     */
    protected abstract List<?> invoke(String selector, List<?> arguments);

    /**
     * @return an error, and nothing in the place of the other arguments
     */
    private static List<?> createFailure(String types) {
        if (!types.startsWith(CALLER)) {
            throw new UnsupportedOperationException("Unknown types of a block for a reply: " + types);
        }
        List<Object> arguments = new ArrayList<>();
        for (int i = CALLER.length(); i < types.length(); i++) {
            switch (types.charAt(i)) {
                case '@': {
                    boolean error = types.startsWith(ERROR, i + 1);
                    arguments.add(error ? createError("NSPOSIXErrorDomain", ENOTSUP, null) : null);
                    if (types.startsWith("\"", i + 1)) {
                        i = types.indexOf('"', i + 2);
                    }
                    break;
                }
                case 'B':
                    arguments.add(false);
                    break;
                case 'i':
                case 'q':
                    arguments.add(0);
                    break;
                default:
                    throw new UnsupportedOperationException("Unknown types of a block for a reply: " + types + " at " + i);
            }
        }
        return arguments;
    }

    static Map<String, Object> createError(String domain, long code, Map<String, Object> info) {
        Map<String, Object> error = createObject("NSError");
        error.put("NSCode", code);
        error.put("NSDomain", domain);
        error.put("NSUserInfo", info);
        return error;
    }

    /**
     * @return an object without its values, which are put into it
     */
    static Map<String, Object> createObject(String className) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put(BinaryPlist16.CLASS, className);
        return object;
    }

    static Map<String, Object> createURL(String url) {
        Map<String, Object> object = createObject("NSURL");
        object.put("NS.base", null);
        object.put("NS.relative", url);
        return object;
    }

    static Map<String, Object> createUUID(UUID uuid) {
        Map<String, Object> object = createObject("NSUUID");
        object.put("NS.uuidbytes", ByteBuffer.allocate(16).putLong(uuid.getMostSignificantBits()).putLong(uuid.getLeastSignificantBits()).array());
        return object;
    }

    static Map<String, Object> createArray(Object... elements) {
        Map<String, Object> array = createObject("NSArray");
        array.put("NS.objects", Arrays.asList(elements));
        return array;
    }

    static Map<String, Object> createDictionary(Map<?, ?> values) {
        Map<String, Object> dictionary = createObject("NSDictionary");
        dictionary.put("NS.keys", new ArrayList<>(values.keySet()));
        dictionary.put("NS.objects", new ArrayList<>(values.values()));
        return dictionary;
    }

    /**
     * @param types those of a block, as the runtime has them: with the size of the arguments, and the offset of each
     */
    static String withoutOffsets(String types) {
        StringBuilder builder = new StringBuilder();
        boolean name = false; // of a class, between quotation marks
        for (char c : types.toCharArray()) {
            name ^= c == '"';
            if (name || !Character.isDigit(c)) {
                builder.append(c);
            }
        }
        return builder.toString();
    }

}
