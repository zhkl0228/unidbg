package com.android.internal.util;

import org.xmlpull.v1.XmlPullParserException;

import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;

public class XmlUtils {
    public static native HashMap<String, ?> readMapXml(InputStream in) throws XmlPullParserException, IOException;
}
