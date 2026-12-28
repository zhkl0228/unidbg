package com.github.unidbg.ios;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSString;
import org.apache.commons.codec.binary.Hex;
import org.junit.Test;

import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

/**
 * Compares with what codesign of macOS writes into a signature for the same entitlements.
 */
public class DerEntitlementsTest {

    @Test
    public void entitlements() {
        NSDictionary nested = new NSDictionary();
        nested.put("z", 1);
        nested.put("B", true);
        NSDictionary entitlements = new NSDictionary();
        entitlements.put("unidbg.name", new NSString("\u00dcber alles" + String.join("", Collections.nCopies(10, " 0123456789"))));
        entitlements.put("unidbg.flag", true);
        entitlements.put("unidbg.off", false);
        entitlements.put("unidbg.count", 70000);
        entitlements.put("unidbg.groups", new NSArray(new NSString("a"), new NSString("unidbg.b")));
        entitlements.put("unidbg.nested", nested);
        assertEquals("7082010d020101b0820106" +
                "30130c0c756e696462672e636f756e74020301117030100c0b756e696462672e666c61670101ff" +
                "301e0c0d756e696462672e67726f757073300d0c01610c08756e696462672e62" +
                "3081880c0b756e696462672e6e616d650c79c39c62657220616c6c6573" + String.join("", Collections.nCopies(10, "2030313233343536373839")) +
                "30210c0d756e696462672e6e6573746564b01030060c01420101ff30060c017a020101" +
                "300f0c0a756e696462672e6f6666010100", Hex.encodeHexString(DerEntitlements.encode(entitlements)));
    }

    @Test
    public void unknownType() {
        NSDictionary entitlements = new NSDictionary();
        entitlements.put("unidbg.real", new NSNumber(1.5));
        assertThrows(UnsupportedOperationException.class, () -> DerEntitlements.encode(entitlements));
    }

}
