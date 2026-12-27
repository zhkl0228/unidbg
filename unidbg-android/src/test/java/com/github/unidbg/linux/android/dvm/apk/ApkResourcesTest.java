package com.github.unidbg.linux.android.dvm.apk;

import org.junit.Test;

import java.io.File;
import java.util.Collections;
import java.util.Locale;
import java.util.stream.Collectors;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/** The APK is built by <code>src/test/native/android/resources/build.sh</code>. */
public class ApkResourcesTest {

    private static ApkResources read(Locale locale) {
        File file = new File("src/test/resources/apk/compact_resources.apk");
        return new ApkResources(Collections.singletonList(ApkFactory.createApk(file)), locale, 34);
    }

    /** With --enable-compact-entries and --enable-sparse-encoding of aapt2: short entries, short offsets, and only those entries that a language has. */
    @Test
    public void encodings() {
        for (Locale locale : new Locale[]{Locale.US, Locale.FRANCE}) {
            ApkResources resources = read(locale);
            for (int i = 0; i < 12; i++) {
                int id = resources.getIdentifier("s" + i, "string", "com.github.unidbg.compact");
                assertEquals("com.github.unidbg.compact:string/s" + i, resources.getName(id));
                boolean french = locale == Locale.FRANCE && (i == 5 || i == 9);
                assertEquals((french ? "texte " : "text ") + i, resources.getValue(id).getText());
            }
            assertEquals(7, resources.getValue(resources.getIdentifier("number", "integer", "com.github.unidbg.compact")).data);
            int names = resources.getIdentifier("names", "array", "com.github.unidbg.compact");
            assertEquals("one,text 3", resources.getArray(names).stream().map(ApkResources.Value::getText).collect(Collectors.joining(",")));
            assertNull(resources.getValue(names));
            assertNull(resources.getName(0x7f030020));
        }
    }

}
