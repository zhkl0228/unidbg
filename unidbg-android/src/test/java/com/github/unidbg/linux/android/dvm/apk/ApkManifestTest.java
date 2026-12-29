package com.github.unidbg.linux.android.dvm.apk;

import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * The manifests aapt2 writes. The APKs in src/test/resources/apk are the output of <code>aapt2 link</code>:
 * no_resources and no_version have the same package and differ in --version-code 7, which no_version was made without;
 * with_resources is another app, whose versionName is a string resource. split has the package and the version code of the
 * former with split="config" in its manifest.
 */
public class ApkManifestTest {

    @Test
    public void noResources() {
        Apk apk = ApkFactory.createApk(getApk("no_resources"));
        assertEquals("com.github.unidbg.noresources", apk.getPackageName());
        assertEquals(7, apk.getVersionCode());
        assertEquals("1.2.3", apk.getVersionName());
        assertTrue(apk.getManifestXml().contains("com.github.unidbg.noresources"));
        assertEquals(34, apk.getTargetSdkVersion());
        assertEquals(40, apk.getFileData("resources.arsc").length);
    }

    @Test
    public void noVersion() {
        Apk apk = ApkFactory.createApk(getApk("no_version"));
        assertEquals("com.github.unidbg.noresources", apk.getPackageName());
        assertEquals(0, apk.getVersionCode());
        assertNull(apk.getVersionName());
        assertEquals(1, apk.getTargetSdkVersion()); // it tells of no version of Android at all
    }

    @Test
    public void withResources() {
        Apk apk = ApkFactory.createApk(getApk("with_resources"));
        assertEquals("com.github.unidbg.resources", apk.getPackageName());
        assertEquals(7, apk.getVersionCode());
        assertEquals("9.8", apk.getVersionName());
    }

    @Test
    public void split() {
        Apk apk = ApkFactory.createApk(getApk("split"));
        assertEquals("com.github.unidbg.noresources", apk.getPackageName());
        assertEquals("config", apk.getSplitName());
        assertNull(ApkFactory.createApk(getApk("no_resources")).getSplitName());
    }

    static File getApk(String name) {
        return new File("src/test/resources/apk/" + name + ".apk");
    }

}
