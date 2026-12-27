package com.github.unidbg.ios.mach;

import com.github.unidbg.ios.mach.BinaryPlist16.CString;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * What an NSXPCConnection sends: the call of a method, or of the block that the method has for its reply.
 */
final class Invocation {

    /**
     * Up to iOS 10 it is an object. Its class is NSInvocation, and its arguments are the values without a key.
     */
    private static final String OBJECT = "inv";
    private static final String OLDER_OBJECT = "in"; // of iOS 7
    private static final String SELECTOR = "se";
    private static final String TYPES = "ty";
    private static final String REPLY = "rb"; // that it is of a block

    final String selector;
    final List<?> arguments;
    private final BinaryPlist16.Format format;
    private final String key; // of the object, null for an array of the selector, the types and the arguments

    private Invocation(BinaryPlist16.Format format, String selector, List<?> arguments, String key) {
        this.format = format;
        this.selector = selector;
        this.arguments = arguments;
        this.key = key;
    }

    static Invocation read(byte[] data) {
        BinaryPlist16.Format format = BinaryPlist16.Format.of(data);
        Object root = BinaryPlist16.read(data);
        if (root instanceof Map) {
            String key = ((Map<?, ?>) root).containsKey(OLDER_OBJECT) ? OLDER_OBJECT : OBJECT;
            Map<?, ?> invocation = (Map<?, ?>) ((Map<?, ?>) root).get(key);
            return new Invocation(format, (String) invocation.get(SELECTOR), (List<?>) invocation.get(BinaryPlist16.WITHOUT_KEY), key);
        }
        List<?> invocation = (List<?>) root;
        return new Invocation(format, (String) invocation.get(0), (List<?>) invocation.get(2), null);
    }

    /**
     * @param types of the block that takes the reply
     */
    byte[] createReply(String types, List<?> arguments) {
        if (key == null) {
            return BinaryPlist16.write(format, Arrays.asList(null, new CString(types), arguments));
        }
        Map<String, Object> invocation = NsXpcService.createObject("NSInvocation");
        invocation.put(TYPES, new CString(types));
        invocation.put(REPLY, true);
        invocation.put(BinaryPlist16.WITHOUT_KEY, arguments);
        return BinaryPlist16.write(format, Collections.singletonMap(key, invocation));
    }

    @Override
    public String toString() {
        return selector + arguments;
    }

}
