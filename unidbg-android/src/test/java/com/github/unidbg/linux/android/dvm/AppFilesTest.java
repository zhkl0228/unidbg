package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import org.apache.commons.io.FileUtils;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * The files that classes of Java open for native code, the assets and the resources of the app, and org.json. The APK with
 * resources is built by <code>src/test/native/android/resources/build.sh</code>.
 */
public class AppFilesTest extends BuiltInJniTestBase {

    private DvmObject<?> file(String path) {
        return callObject(null, "java/io/File-><init>(Ljava/lang/String;)V", path);
    }

    private Object file(String path, String method, Object... args) {
        return call(file(path), "java/io/File->" + method, args);
    }

    private String strings(DvmObject<?> array) {
        return Arrays.stream(((ArrayObject) array).getValue()).map(object -> String.valueOf(object.getValue())).sorted().collect(Collectors.joining(","));
    }

    private void write(DvmObject<?> stream, String text) {
        call(stream, "java/io/FileOutputStream->write([B)V", (Object) text.getBytes(StandardCharsets.UTF_8));
        call(stream, "java/io/FileOutputStream->close()V");
    }

    private String read(DvmObject<?> stream) {
        String type = "java/io/InputStream"; // as native code has it that got the stream from a method
        ByteArray buffer = new ByteArray(vm, new byte[(int) call(stream, type + "->available()I") + 1]);
        int count = (int) call(stream, type + "->read([B)I", buffer);
        assertEquals(-1, call(stream, type + "->read()I"));
        call(stream, type + "->close()V");
        return new String(buffer.getValue(), 0, count, StandardCharsets.UTF_8);
    }

    @Test
    public void files() throws IOException {
        for (int sdk : new int[]{19, 23}) {
            open(sdk, sdk != 19);
            String directory = "/data/local/tmp/own";
            assertEquals(false, file(directory + "/a/b", "mkdir()Z"));
            assertEquals(true, file(directory + "/a/b", "mkdirs()Z"));
            assertEquals(false, file(directory + "/a/b", "mkdirs()Z"));
            assertEquals(true, file(directory + "/a", "isDirectory()Z"));
            assertEquals(false, file(directory + "/a", "isFile()Z"));

            String path = directory + "/a/file";
            assertEquals(false, file(path, "exists()Z"));
            assertEquals(0L, file(path, "length()J"));
            write(callObject(null, "java/io/FileOutputStream-><init>(Ljava/lang/String;)V", path), "content");
            write(callObject(null, "java/io/FileOutputStream-><init>(Ljava/io/File;Z)V", file(path), 1), " and more");
            assertEquals(16L, file(path, "length()J"));
            assertEquals("content and more", FileUtils.readFileToString(new File(app.getEmulator().getFileSystem().getRootDir(), path), StandardCharsets.UTF_8));
            assertEquals("content and more", read(callObject(null, "java/io/FileInputStream-><init>(Ljava/io/File;)V", file(path))));
            assertEquals(true, file(path, "canRead()Z"));
            assertEquals(false, file(path, "canExecute()Z"));
            assertEquals(true, file(path, "setExecutable(Z)Z", 1));
            assertEquals(true, file(path, "canExecute()Z"));
            assertEquals(true, file(path, "setLastModified(J)Z", 1600000000000L));
            assertEquals(1600000000000L, file(path, "lastModified()J"));

            assertEquals(true, file(directory + "/new", "createNewFile()Z"));
            assertEquals(false, file(directory + "/new", "createNewFile()Z"));
            assertEquals("a,new", strings((DvmObject<?>) file(directory, "list()[Ljava/lang/String;")));
            DvmObject<?> files = (DvmObject<?>) file(directory + "/a/", "listFiles()[Ljava/io/File;");
            assertEquals("[Ljava/io/File;", files.getObjectType().getClassName());
            assertEquals(2, ((ArrayObject) files).length());
            assertNull(file(path, "list()[Ljava/lang/String;"));
            assertEquals(true, file(path, "renameTo(Ljava/io/File;)Z", file(directory + "/moved")));
            assertEquals(false, file(directory + "/a", "delete()Z"));
            assertEquals(true, file(directory + "/a/b", "delete()Z"));
            assertEquals(true, file(directory + "/a", "delete()Z"));
            assertEquals(true, file(directory + "/moved", "delete()Z"));
            assertEquals("new", strings((DvmObject<?>) file(directory, "list()[Ljava/lang/String;")));
        }
    }

    @Test
    public void paths() {
        assertEquals("/a/b", string((DvmObject<?>) file("/a/./c/../b", "getCanonicalPath()Ljava/lang/String;")));
        assertEquals(true, file("/a/b", "equals(Ljava/lang/Object;)Z", file("/a//b")));
        assertEquals(false, file("/a/b", "equals(Ljava/lang/Object;)Z", "/a/b"));
        assertEquals("/a/b".hashCode() ^ 1234321, file("/a/b", "hashCode()I"));
        assertEquals(true, file("/a/.b", "isHidden()Z"));
        assertEquals("/", string(callObject(null, "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", "user.dir")));
        assertUnsupported("java/io/File->toURI()Ljava/net/URI;", () -> file("/a", "toURI()Ljava/net/URI;"));

        DvmObject<?> temporary = callObject(null, "java/io/File->createTempFile(Ljava/lang/String;Ljava/lang/String;)Ljava/io/File;", "own", null);
        String path = (String) string(callObject(temporary, "java/io/File->getPath()Ljava/lang/String;"));
        assertTrue(path, path.startsWith("/data/user/0/com.github.unidbg.noresources/cache/own") && path.endsWith(".tmp"));
        assertEquals(true, call(temporary, "java/io/File->exists()Z"));
        assertThrown("java/lang/IllegalArgumentException", "prefix must be at least 3 characters",
                () -> callObject(null, "java/io/File->createTempFile(Ljava/lang/String;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;", "ab", ".x", file("/data")));
    }

    /** Those of the kernel, and the readers of Java around a stream. */
    @Test
    public void readers() {
        DvmObject<?> stream = callObject(null, "java/io/FileInputStream-><init>(Ljava/lang/String;)V", "/proc/self/maps");
        DvmObject<?> reader = callObject(null, "java/io/InputStreamReader-><init>(Ljava/io/InputStream;)V", stream);
        DvmObject<?> buffered = callObject(null, "java/io/BufferedReader-><init>(Ljava/io/Reader;)V", reader);
        String line = (String) string(callObject(buffered, "java/io/BufferedReader->readLine()Ljava/lang/String;"));
        assertTrue(line, line.contains("-") && line.contains(" r"));
        call(buffered, "java/io/BufferedReader->close()V");
        assertThrown("java/io/IOException", "Stream Closed", () -> call(stream, "java/io/FileInputStream->read()I"));

        DvmObject<?> writer = callObject(null, "java/io/FileWriter-><init>(Ljava/io/File;)V", file("/data/text"));
        call(writer, "java/io/FileWriter->write(Ljava/lang/String;)V", "a\u4e2d\nb");
        call(writer, "java/io/FileWriter->close()V");
        assertEquals(6L, file("/data/text", "length()J"));
        DvmObject<?> lines = callObject(null, "java/io/BufferedReader-><init>(Ljava/io/Reader;)V", callObject(null, "java/io/FileReader-><init>(Ljava/lang/String;)V", "/data/text"));
        assertEquals("a\u4e2d", string(callObject(lines, "java/io/BufferedReader->readLine()Ljava/lang/String;")));

        DvmObject<?> input = callObject(null, "java/io/FileInputStream-><init>(Ljava/lang/String;)V", "/data/text");
        DvmObject<?> descriptor = callObject(input, "java/io/FileInputStream->getFD()Ljava/io/FileDescriptor;");
        int fd = vm.jni.getIntField(vm, descriptor, new DvmField(vm.resolveClass("java/io/FileDescriptor"), "descriptor", "I", false));
        assertTrue(vm.getEmulator().getSyscallHandler().getFileIO(fd).toString().endsWith("text"));
    }

    @Test
    public void errors() throws IOException {
        String type = "java/io/FileNotFoundException";
        assertThrown(type, "/data/none: open failed: ENOENT (No such file or directory)", () -> assertNull(call(null, "java/io/FileInputStream-><init>(Ljava/lang/String;)V", "/data/none")));
        assertThrown(type, "/data: open failed: EISDIR (Is a directory)", () -> assertNull(call(null, "java/io/FileInputStream-><init>(Ljava/lang/String;)V", "/data")));
        assertThrown(type, "/data: open failed: EISDIR (Is a directory)", () -> assertNull(call(null, "java/io/FileOutputStream-><init>(Ljava/lang/String;)V", "/data")));
        file("/data/text", "createNewFile()Z");
        assertThrown("java/io/IOException", "open failed: ENOTDIR (Not a directory)", () -> assertEquals(false, file("/data/text/none", "createNewFile()Z")));
        open(31, true);
        file("/data/text", "createNewFile()Z");
        assertThrown("java/io/IOException", "Not a directory", () -> assertEquals(false, file("/data/text/none", "createNewFile()Z")));
    }

    /** The files that a Context has by their names. */
    @Test
    public void contextFiles() {
        DvmObject<?> context = callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;");
        String type = "android/content/Context->";
        assertEquals("", strings(callObject(context, type + "fileList()[Ljava/lang/String;")));
        write(callObject(context, type + "openFileOutput(Ljava/lang/String;I)Ljava/io/FileOutputStream;", "own", 0), "one");
        write(callObject(context, type + "openFileOutput(Ljava/lang/String;I)Ljava/io/FileOutputStream;", "own", 0x8000), " two");
        assertEquals("one two", read(callObject(context, type + "openFileInput(Ljava/lang/String;)Ljava/io/FileInputStream;", "own")));
        assertEquals(7L, file("/data/data/com.github.unidbg.noresources/files/own", "length()J"));
        assertEquals("own", strings(callObject(context, type + "fileList()[Ljava/lang/String;")));
        assertEquals(true, call(context, type + "deleteFile(Ljava/lang/String;)Z", "own"));
        assertEquals(false, call(context, type + "deleteFile(Ljava/lang/String;)Z", "own"));
        assertThrown("java/lang/IllegalArgumentException", "File a/b contains a path separator", () -> call(context, type + "openFileInput(Ljava/lang/String;)Ljava/io/FileInputStream;", "a/b"));
    }

    @Test
    public void assets() throws IOException {
        open("resources.apk", 23, true);
        DvmObject<?> context = callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;");
        DvmObject<?> assets = callObject(context, "android/content/Context->getAssets()Landroid/content/res/AssetManager;");
        String type = "android/content/res/AssetManager->";
        DvmObject<?> stream = callObject(assets, type + "open(Ljava/lang/String;)Ljava/io/InputStream;", "dir/sub/nested.txt");
        assertTrue(stream.getObjectType().isInstance(vm.resolveClass("java/io/InputStream")));
        assertEquals(6, call(stream, "android/content/res/AssetManager$AssetInputStream->available()I"));
        assertEquals("nested", read(stream));
        assertEquals("dir,top.txt", strings(callObject(assets, type + "list(Ljava/lang/String;)[Ljava/lang/String;", "")));
        assertEquals("file.txt,sub", strings(callObject(assets, type + "list(Ljava/lang/String;)[Ljava/lang/String;", "dir")));
        assertEquals("", strings(callObject(assets, type + "list(Ljava/lang/String;)[Ljava/lang/String;", "none")));
        assertThrown("java/io/FileNotFoundException", "none", () -> call(assets, type + "open(Ljava/lang/String;I)Ljava/io/InputStream;", "none", 3));
    }

    private DvmObject<?> openResources(int sdk) throws IOException {
        open("resources.apk", sdk, true);
        DvmObject<?> context = callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;");
        return callObject(context, "android/app/Application->getResources()Landroid/content/res/Resources;");
    }

    private static final String RESOURCES = "android/content/res/Resources->";

    private int identifier(DvmObject<?> resources, String type, String name) {
        return (int) call(resources, RESOURCES + "getIdentifier(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I", name, type, "com.github.unidbg.resources");
    }

    private Object string(DvmObject<?> resources, String name) {
        return string(callObject(resources, RESOURCES + "getString(I)Ljava/lang/String;", identifier(resources, "string", name)));
    }

    @Test
    public void resources() throws IOException {
        Locale locale = Locale.getDefault();
        try {
            Locale.setDefault(Locale.US);
            DvmObject<?> resources = openResources(23);
            int name = identifier(resources, "string", "app_name");
            assertEquals(0x7f0a0001, name);
            assertEquals(name, identifier(resources, null, "string/app_name"));
            assertEquals(name, identifier(resources, null, "com.github.unidbg.resources:string/app_name"));
            assertEquals(0, identifier(resources, "string", "none"));
            assertEquals(0, identifier(resources, "none", "app_name"));
            assertUnsupported(RESOURCES + "getIdentifier", () -> identifier(resources, null, "android:string/ok"));
            assertEquals("com.github.unidbg.resources:string/app_name", string(callObject(resources, RESOURCES + "getResourceName(I)Ljava/lang/String;", name)));
            assertEquals("string", string(callObject(resources, RESOURCES + "getResourceTypeName(I)Ljava/lang/String;", name)));
            assertEquals("app_name", string(callObject(resources, RESOURCES + "getResourceEntryName(I)Ljava/lang/String;", name)));
            assertEquals("com.github.unidbg.resources", string(callObject(resources, RESOURCES + "getResourcePackageName(I)Ljava/lang/String;", name)));

            assertEquals("Sample", string(resources, "app_name"));
            assertEquals("Sample", string(resources, "alias"));
            assertEquals("a bold word", string(resources, "styled"));
            assertUnsupported(RESOURCES + "getText", () -> call(resources, RESOURCES + "getText(I)Ljava/lang/CharSequence;", identifier(resources, "string", "styled")));
            assertEquals("\u4e2d \ud83d\ude00 \u00e9", string(resources, "wide"));
            assertEquals("lollipop", string(resources, "old"));
            assertEquals("phone", string(resources, "tablet"));
            assertEquals(-5, call(resources, RESOURCES + "getInteger(I)I", identifier(resources, "integer", "number")));
            assertEquals("0xff", string(callObject(resources, RESOURCES + "getString(I)Ljava/lang/String;", identifier(resources, "integer", "hex"))));
            assertEquals("1.5", string(callObject(resources, RESOURCES + "getString(I)Ljava/lang/String;", identifier(resources, "dimen", "ratio"))));
            assertEquals(true, call(resources, RESOURCES + "getBoolean(I)Z", identifier(resources, "bool", "yes")));
            assertEquals(false, call(resources, RESOURCES + "getBoolean(I)Z", identifier(resources, "bool", "no")));
            assertEquals(0xffff0000, call(resources, RESOURCES + "getColor(I)I", identifier(resources, "color", "red")));
            ArrayObject names = (ArrayObject) callObject(resources, RESOURCES + "getStringArray(I)[Ljava/lang/String;", identifier(resources, "array", "names"));
            assertEquals("[one, Sample, three]", Arrays.stream(names.getValue()).map(DvmObject::getValue).collect(Collectors.toList()).toString());
            IntArray numbers = (IntArray) callObject(resources, RESOURCES + "getIntArray(I)[I", identifier(resources, "array", "numbers"));
            assertArrayEquals(new int[]{1, -2, 16}, numbers.getValue());
            assertEquals("raw data", read(callObject(resources, RESOURCES + "openRawResource(I)Ljava/io/InputStream;", identifier(resources, "raw", "data"))));

            String notFound = "android/content/res/Resources$NotFoundException";
            assertThrown(notFound, "String resource ID #0x7f0a00ff", () -> assertNull(call(resources, RESOURCES + "getString(I)Ljava/lang/String;", 0x7f0a00ff)));
            assertThrown(notFound, "Resource ID #0x7f070009", () -> assertEquals(0, call(resources, RESOURCES + "getInteger(I)I", 0x7f070009)));
            assertThrown(notFound, "Resource ID #0x7f0a0001 type #0x3 is not valid", () -> call(resources, RESOURCES + "getInteger(I)I", name));
            assertThrown(notFound, "String array resource ID #0x7f0a0001", () -> call(resources, RESOURCES + "getStringArray(I)[Ljava/lang/String;", name));
            assertThrown(notFound, "File (null) from resource ID #0x7f070001", () -> call(resources, RESOURCES + "openRawResource(I)Ljava/io/InputStream;", 0x7f070001));
            assertUnsupported("Resource 0x104000a", () -> call(resources, RESOURCES + "getString(I)Ljava/lang/String;", 0x104000a));
            assertUnsupported("Resource 0x7f050000", () -> call(resources, RESOURCES + "openRawResource(I)Ljava/io/InputStream;", identifier(resources, "drawable", "icon")));
            assertUnsupported(RESOURCES + "getDisplayMetrics", () -> call(resources, RESOURCES + "getDisplayMetrics()Landroid/util/DisplayMetrics;"));
        } finally {
            Locale.setDefault(locale);
        }
    }

    /** Which value it is depends on the language and on the version of Android. */
    @Test
    public void configurations() throws IOException {
        Locale locale = Locale.getDefault();
        try {
            for (String[] expected : new String[][]{{"zh-CN", "\u4f8b\u5b50"}, {"zh-TW", "TW"}, {"zh-Hant-HK", "HK"}, {"zh-HK", "\u4f8b\u5b50"}, {"fil-PH", "FIL"}, {"de-DE", "Sample"}}) {
                Locale.setDefault(Locale.forLanguageTag(expected[0]));
                assertEquals(expected[0], expected[1], string(openResources(23), "app_name"));
            }
            Locale.setDefault(Locale.CHINA);
            DvmObject<?> resources = openResources(19);
            assertEquals("before", string(resources, "old"));
            assertEquals(86, call(resources, RESOURCES + "getInteger(I)I", identifier(resources, "integer", "number")));
            assertEquals("zh data", read(callObject(resources, RESOURCES + "openRawResource(I)Ljava/io/InputStream;", identifier(resources, "raw", "data"))));
            assertEquals("twelve", string(openResources(31), "old"));
        } finally {
            Locale.setDefault(locale);
        }
    }

    @Test
    public void json() {
        String object = "org/json/JSONObject", array = "org/json/JSONArray";
        DvmObject<?> json = callObject(null, object + "-><init>()V");
        assertEquals(object, json.getObjectType().getClassName());
        assertEquals(json, call(json, object + "->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;", "z", "a/\"b\u4e2d"));
        call(json, object + "->put(Ljava/lang/String;I)Lorg/json/JSONObject;", "number", 42);
        call(json, object + "->put(Ljava/lang/String;D)Lorg/json/JSONObject;", "half", 0.5);
        call(json, object + "->put(Ljava/lang/String;D)Lorg/json/JSONObject;", "whole", 2.0);
        call(json, object + "->put(Ljava/lang/String;Z)Lorg/json/JSONObject;", "a", 1);
        DvmObject<?> list = callObject(null, array + "-><init>()V");
        call(list, array + "->put(Ljava/lang/Object;)Lorg/json/JSONArray;", "x");
        call(list, array + "->put(J)Lorg/json/JSONArray;", 1L << 40);
        call(json, object + "->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;", "list", list);
        String text = "{\"z\":\"a\\/\\\"b\u4e2d\",\"number\":42,\"half\":0.5,\"whole\":2,\"a\":true,\"list\":[\"x\",1099511627776]}";
        assertEquals(text, string(callObject(json, object + "->toString()Ljava/lang/String;")));
        assertEquals(text, string(callObject(json, "java/lang/Object->toString()Ljava/lang/String;")));

        DvmObject<?> parsed = callObject(null, object + "-><init>(Ljava/lang/String;)V", text);
        assertEquals("42", string(callObject(parsed, object + "->getString(Ljava/lang/String;)Ljava/lang/String;", "number")));
        assertEquals("other", string(callObject(parsed, object + "->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "none", "other")));
        DvmObject<?> parsedList = callObject(parsed, object + "->getJSONArray(Ljava/lang/String;)Lorg/json/JSONArray;", "list");
        assertEquals(array, parsedList.getObjectType().getClassName());
        assertEquals(2, call(parsedList, array + "->length()I"));
        assertEquals(1L << 40, call(parsedList, array + "->getLong(I)J", 1));
        DvmObject<?> keys = callObject(parsed, object + "->keys()Ljava/util/Iterator;");
        assertEquals("z", string(callObject(keys, "java/util/Iterator->next()Ljava/lang/Object;")));

        assertThrown("org/json/JSONException", "No value for none", () -> call(parsed, object + "->getInt(Ljava/lang/String;)I", "none"));
        assertThrown("org/json/JSONException", "Value x of type java.lang.String cannot be converted to JSONObject", () -> assertNull(call(null, object + "-><init>(Ljava/lang/String;)V", "x")));
        assertNotEquals(json, parsed);
    }

}
