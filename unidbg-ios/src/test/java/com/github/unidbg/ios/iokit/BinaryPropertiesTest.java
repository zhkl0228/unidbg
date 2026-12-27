package com.github.unidbg.ios.iokit;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.junit.Test;

import static org.junit.Assert.assertEquals;

/**
 * The properties that go between IOKit and the kernel, with one that IOKit of iOS 12.5.8 has written.
 */
public class BinaryPropertiesTest {

    @Test
    public void matching() throws DecoderException {
        String hex = "d3000000" + "01000081" + "10000008494f50726f7669646572436c61737300" + "16000089494f506c6174666f726d4578706572744465766963650000";
        NSDictionary matching = new NSDictionary();
        matching.put("IOProviderClass", "IOPlatformExpertDevice");
        assertEquals(matching, BinaryProperties.read(Hex.decodeHex(hex)));
        assertEquals(hex, Hex.encodeHexString(BinaryProperties.write(matching)));
    }

    @Test
    public void kinds() {
        NSDictionary properties = new NSDictionary();
        properties.put("data", new NSData(new byte[]{1, 2, 3, 4, 5}));
        properties.put("yes", new NSNumber(true));
        properties.put("no", new NSNumber(false));
        properties.put("numbers", new NSArray(new NSNumber(7), new NSNumber(-7), new NSNumber(0x123456789abcdefL)));
        properties.put("none", new NSArray(0));
        properties.put("empty", new NSDictionary());
        properties.put("text", "中文");
        assertEquals(properties, BinaryProperties.read(BinaryProperties.write(properties)));
    }

    /**
     * What was there before is not written a second time by the library.
     */
    @Test
    public void repeated() throws DecoderException {
        NSDictionary properties = (NSDictionary) BinaryProperties.read(Hex.decodeHex("d3000000" + "02000081" + "0200000861000000" + "0100000978000000" + "0200000862000000" + "0200008c"));
        assertEquals("x", properties.get("a").toString());
        assertEquals("x", properties.get("b").toString());
    }

}
