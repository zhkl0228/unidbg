package com.github.unidbg.ios.mach;

import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * The property lists of NSXPC, with those that Foundation of iOS 12.5.8 has written.
 */
public class BinaryPlist16Test {

    /**
     * The invocation of a method with a text, and nil in the place of the block for the reply.
     */
    @Test
    public void invocation() throws DecoderException {
        Invocation invocation = Invocation.read(Hex.decodeHex("62706c6973743136a038000000000000007e616e737765723a7265706c793a007776403a40403f00a0380000000000000063790065007300e0"));
        assertEquals("answer:reply:", invocation.selector);
        assertEquals(Arrays.asList("yes", null), invocation.arguments);
        byte[] reply = Hex.decodeHex("62706c6973743136a02400000000000000e07676403f406900a02400000000000000b01100");
        assertArrayEquals(reply, invocation.createReply("v@?@i", Arrays.asList(true, 0)));
        assertEquals(Arrays.asList(null, "v@?@i", Arrays.asList(true, 0L)), BinaryPlist16.read(reply));
    }

    /**
     * One of iOS 10, for libMobileGestalt.
     */
    @Test
    public void olderInvocation() throws DecoderException {
        Invocation invocation = Invocation.read(Hex.decodeHex("62706c6973743136d09b0000000000000074696e7600d09b000000000000007724636c617373007d4e53496e766f636174696f6e00737479007776403a40403f00737365007f1122676574536572766572416e73776572466f725175657374696f6e3a7265706c793a00e06f11166f004200620074004a00380078002b0073003100710030004f006b00610069006f006300500075006f006700e0e0"));
        assertEquals("getServerAnswerForQuestion:reply:", invocation.selector);
        assertEquals(Arrays.asList("oBbtJ8x+s1q0OkaiocPuog", null), invocation.arguments);
        Map<?, ?> reply = (Map<?, ?>) BinaryPlist16.read(invocation.createReply("v@?@i", Arrays.asList(null, 7)));
        Map<String, Object> expected = new HashMap<>();
        expected.put(BinaryPlist16.CLASS, "NSInvocation");
        expected.put("ty", "v@?@i");
        expected.put("rb", true);
        expected.put(BinaryPlist16.WITHOUT_KEY, Arrays.asList(null, 7L));
        assertEquals(Collections.singletonMap("inv", expected), reply);
    }

    @Test
    public void kinds() {
        char[] text = new char[300];
        Arrays.fill(text, '中');
        Map<String, Object> dictionary = new HashMap<>();
        dictionary.put(BinaryPlist16.CLASS, "NSError");
        dictionary.put("NSCode", 45L);
        List<Object> values = Arrays.asList(0xffL, 0x100L, 0xffffL, 0x10000L, 0xffffffffL, 0x100000000L, -1L, Long.MIN_VALUE, 0.5, false,
                "", "fifteen letters", new String(text), dictionary, Collections.emptyList());
        assertEquals(values, BinaryPlist16.read(BinaryPlist16.write(values)));
        byte[] data = new byte[70000];
        assertArrayEquals(data, (byte[]) BinaryPlist16.read(BinaryPlist16.write(data)));
    }

    @Test
    public void typesOfBlocks() {
        assertEquals("v@?@i", NsXpcService.withoutOffsets("v20@?0@8i16"));
        assertEquals("v@?@\"NSData\"@\"Class16\"", NsXpcService.withoutOffsets("v24@?0@\"NSData\"8@\"Class16\"16"));
    }

}
