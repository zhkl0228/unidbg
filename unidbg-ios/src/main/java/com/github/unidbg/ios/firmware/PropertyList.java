package com.github.unidbg.ios.firmware;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

final class PropertyList {

    private PropertyList() {
    }

    static NSDictionary parse(byte[] plist) throws IOException {
        try {
            return (NSDictionary) PropertyListParser.parse(plist);
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Not a property list: " + new String(plist, 0, Math.min(plist.length, 256), StandardCharsets.ISO_8859_1), e);
        }
    }

}
