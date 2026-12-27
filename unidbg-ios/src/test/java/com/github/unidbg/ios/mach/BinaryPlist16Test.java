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
        Object invocation = BinaryPlist16.read(Hex.decodeHex("62706c6973743136a038000000000000007e616e737765723a7265706c793a007776403a40403f00a0380000000000000063790065007300e0"));
        assertEquals(Arrays.asList("answer:reply:", "v@:@@?", Arrays.asList("yes", null)), invocation);
    }

    @Test
    public void reply() throws DecoderException {
        byte[] reply = Hex.decodeHex("62706c6973743136a02400000000000000e07676403f406900a02400000000000000b01100");
        assertEquals(Arrays.asList(null, "v@?@i", Arrays.asList(true, 0L)), BinaryPlist16.read(reply));
        assertArrayEquals(reply, BinaryPlist16.writeReply("v@?@i", Arrays.asList(true, 0)));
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
        assertEquals(Arrays.asList(null, "v@?@", values), BinaryPlist16.read(BinaryPlist16.writeReply("v@?@", values)));
        byte[] data = new byte[70000];
        List<?> reply = (List<?>) BinaryPlist16.read(BinaryPlist16.writeReply("v@?@", Collections.singletonList(data)));
        assertArrayEquals(data, (byte[]) ((List<?>) reply.get(2)).get(0));
    }

    @Test
    public void typesOfBlocks() {
        assertEquals("v@?@i", NsXpcService.withoutOffsets("v20@?0@8i16"));
        assertEquals("v@?@\"NSData\"@\"Class16\"", NsXpcService.withoutOffsets("v24@?0@\"NSData\"8@\"Class16\"16"));
    }

}
