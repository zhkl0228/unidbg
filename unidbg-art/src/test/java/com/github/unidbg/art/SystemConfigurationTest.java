package com.github.unidbg.art;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

/**
 * A directory with the descriptions of a few modules, as those of Android 16 are.
 */
public class SystemConfigurationTest {

    private static final int BOOT_CLASS_PATH = 1, SYSTEM_SERVER_CLASS_PATH = 2, COMPILER_CLASS_PATH = 3;

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private static byte[] text(int number, String value) {
        return message(number, value.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] message(int number, byte[]... fields) {
        byte[] content = join(fields);
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        message.write(number << 3 | 2);
        int length = content.length;
        for (; length > 0x7f; length >>>= 7) {
            message.write(length | 0x80);
        }
        message.write(length);
        message.write(content, 0, content.length);
        return message.toByteArray();
    }

    private static byte[] join(byte[]... fields) {
        ByteArrayOutputStream joined = new ByteArrayOutputStream();
        for (byte[] field : fields) {
            joined.write(field, 0, field.length);
        }
        return joined.toByteArray();
    }

    private static byte[] jar(String path, int classPath) {
        return message(1, text(1, path), new byte[]{2 << 3, (byte) classPath}, text(3, "31"));
    }

    private void write(String path, byte[]... content) throws IOException {
        Path file = folder.getRoot().toPath().resolve(path);
        Files.createDirectories(file.getParent());
        Files.write(file, join(content));
    }

    @Before
    public void createModules() throws IOException {
        write("system/etc/public.libraries.txt", "libc.so nopreload\nlibicu.so\nliblog.so\nlibneuralnetworks.so\n".getBytes(StandardCharsets.UTF_8));
        write("system/etc/classpaths/bootclasspath.pb", jar("/system/framework/framework.jar", BOOT_CLASS_PATH), jar("/system/framework/ext.jar", BOOT_CLASS_PATH));
        String longPath = "/apex/com.android.art/javalib/" + String.join("", Collections.nCopies(30, "a long name ")) + ".jar";
        write("apex/com.android.art/etc/classpaths/bootclasspath.pb", jar("/apex/com.android.art/javalib/core-oj.jar", BOOT_CLASS_PATH),
                jar("/apex/com.android.art/javalib/core-oj.jar", COMPILER_CLASS_PATH), jar(longPath, SYSTEM_SERVER_CLASS_PATH));
        write("apex/com.android.art/apex_manifest.pb", text(1, "com.android.art"), new byte[]{2 << 3, (byte) 0x80, 1}, text(7, "libnativehelper.so"), text(9, "libicu_jni.so"), text(9, "libjavacore.so"));
        write("apex/com.android.adbd/apex_manifest.pb", text(1, "com.android.adbd"));
        write("apex/com.android.i18n/apex_manifest.pb", text(1, "com.android.i18n"), text(7, "libandroidicu.so"), text(7, "libicu.so"));
        write("apex/com.android.wifi/etc/classpaths/bootclasspath.pb", jar("/apex/com.android.wifi/javalib/framework-wifi.jar", BOOT_CLASS_PATH));
        write("apex/com.android.wifi/apex_manifest.pb", text(1, "com.android.wifi"));
    }

    @Test
    public void bootClassPath() {
        assertEquals("/apex/com.android.art/javalib/core-oj.jar:/system/framework/framework.jar:/system/framework/ext.jar:/apex/com.android.wifi/javalib/framework-wifi.jar",
                new SystemConfiguration(folder.getRoot()).getBootClassPath());
    }

    @Test
    public void moduleLibraries() {
        SystemConfiguration configuration = new SystemConfiguration(folder.getRoot());
        assertArrayEquals(new String[]{"com.android.adbd", "com.android.art", "com.android.i18n", "com.android.wifi"}, configuration.getModules());
        assertEquals("public com_android_i18n libicu.so\njni com_android_art libicu_jni.so:libjavacore.so\n", new String(configuration.getModuleLibraries(), StandardCharsets.UTF_8));
    }

    @Test
    public void splitPermissions() throws IOException {
        write("system/etc/permissions/platform.xml", ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<permissions>\n    <permission name=\"android.permission.INTERNET\" >\n        <group gid=\"inet\" />\n    </permission>\n"
                + "    <split-permission name=\"android.permission.ACCESS_FINE_LOCATION\">\n        <new-permission name=\"android.permission.ACCESS_COARSE_LOCATION\" />\n    </split-permission>\n"
                + "    <split-permission name=\"android.permission.READ_CONTACTS\"\n                      targetSdk=\"16\">\n        <new-permission name=\"android.permission.READ_CALL_LOG\" />\n    </split-permission>\n</permissions>\n")
                .getBytes(StandardCharsets.UTF_8));
        List<String> permissions = new SystemConfiguration(folder.getRoot()).getSplitPermissions().stream()
                .map(permission -> permission.name + " " + permission.newPermission + " " + permission.targetSdk).collect(Collectors.toList());
        assertEquals(Arrays.asList("android.permission.ACCESS_FINE_LOCATION android.permission.ACCESS_COARSE_LOCATION 10001", "android.permission.READ_CONTACTS android.permission.READ_CALL_LOG 16"), permissions);
    }

    @Test
    public void unknownFieldType() {
        String message = assertThrows(IllegalArgumentException.class, () -> new ProtoMessage(new byte[]{1 << 3, 5, 2 << 3 | 5, 1, 2, 3, 4})).getMessage();
        assertEquals("Unknown type 5 of the field at 2 in 08051501020304", message);
    }

}
