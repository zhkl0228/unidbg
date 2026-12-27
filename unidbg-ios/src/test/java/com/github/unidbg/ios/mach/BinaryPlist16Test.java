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
 * The property lists of NSXPC, with those that Foundation has written: of iOS 12.5.8, unless it says otherwise.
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

    /**
     * One of iOS 14.8, for CoreTelephony, where the class of the second object has the key of the first one.
     */
    @Test
    public void reference() throws DecoderException {
        Invocation invocation = Invocation.read(Hex.decodeHex("62706c6973743137a040010000000000007f112c636f70794d6f62696c6553756273637269626572436f756e747279436f64653a636f6d706c6574696f6e3a007f110f76333240303a38403136403f323400a04001000000000000d03f010000000000007724636c617373007f1120435458504353657276696365537562736372697074696f6e436f6e746578740078736c6f745f6964001101796c6162656c5f696400e0766c6162656c00e07d70686f6e655f6e756d62657200e07f1114757365725f646174615f70726566657272656400e07f1113757365725f64656661756c745f766f69636500e0757575696400d024010000000000008164774e5355554944007d4e532e757569646279746573004f1110000000000000000000000000000000017d697353696d50726573656e7400c07a697353696d476f6f6400b0e0"));
        assertEquals("copyMobileSubscriberCountryCode:completion:", invocation.selector);
        Map<?, ?> context = (Map<?, ?>) invocation.arguments.get(0);
        assertEquals("CTXPCServiceSubscriptionContext", context.get(BinaryPlist16.CLASS));
        Map<?, ?> uuid = (Map<?, ?>) context.get("uuid");
        assertEquals("NSUUID", uuid.get(BinaryPlist16.CLASS));
        assertArrayEquals(new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, (byte[]) uuid.get("NS.uuidbytes"));
        byte[] reply = invocation.createReply("v@?@@", Arrays.asList("310", null));
        assertEquals(BinaryPlist16.Format.BPLIST_17, BinaryPlist16.Format.of(reply));
        assertEquals(Arrays.asList(null, "v@?@@", Arrays.asList("310", null)), BinaryPlist16.read(reply));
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
        assertEquals(values, BinaryPlist16.read(BinaryPlist16.write(BinaryPlist16.Format.BPLIST_16, values)));
        byte[] data = new byte[70000];
        assertArrayEquals(data, (byte[]) BinaryPlist16.read(BinaryPlist16.write(BinaryPlist16.Format.BPLIST_17, data)));
    }

    @Test
    public void typesOfBlocks() {
        assertEquals("v@?@i", NsXpcService.withoutOffsets("v20@?0@8i16"));
        assertEquals("v@?@\"NSData\"@\"Class16\"", NsXpcService.withoutOffsets("v24@?0@\"NSData\"8@\"Class16\"16"));
    }

}
