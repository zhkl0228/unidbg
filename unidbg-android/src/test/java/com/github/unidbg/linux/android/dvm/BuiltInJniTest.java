package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.io.FileUtils;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** What {@link AbstractJni} answers by itself, called as native code does. {@link JavaApiTest} does so with real native code. */
public class BuiltInJniTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private AndroidApp app;
    private BaseVM vm;

    @Before
    public void open() throws IOException {
        open(23, true);
    }

    private void open(int sdk, boolean is64Bit) throws IOException {
        close();
        app = AndroidApp.builder(new File("src/test/resources/apk/signed.apk")).setSdk(sdk).set64Bit(is64Bit).setRootDir(folder.newFolder())
                .addBackendFactory(TestBackends.of(is64Bit).get(0)).open();
        vm = (BaseVM) app.getVM();
    }

    @After
    public void close() throws IOException {
        if (app != null) {
            app.close();
        }
    }

    private static final class Arguments extends VarArg {
        Arguments(BaseVM vm, DvmMethod method, Object... values) {
            super(vm, method);
            for (Object value : values) {
                args.add(value == null ? 0 : value instanceof DvmObject ? vm.addLocalObject((DvmObject<?>) value) : value);
            }
        }
    }

    /**
     * @param values an object for native code, or a string or an array of bytes for one, or an Integer, a Long, a Float, a Double
     */
    private Object call(DvmObject<?> object, String signature, Object... values) {
        int index = signature.indexOf("->"), args = signature.indexOf('(');
        DvmClass dvmClass = vm.resolveClass(signature.substring(0, index));
        DvmMethod method = new DvmMethod(dvmClass, signature.substring(index + 2, args), signature.substring(args), object == null);
        Object[] arguments = Arrays.stream(values).map(value -> value instanceof String || value instanceof byte[] ? ProxyDvmObject.createObject(vm, value) : value).toArray();
        VarArg varArg = new Arguments(vm, method, arguments);
        Jni jni = vm.jni;
        if (method.isConstructor() && object == null) {
            return jni.newObject(vm, dvmClass, method, varArg);
        }
        boolean isStatic = object == null;
        switch (signature.charAt(signature.indexOf(')') + 1)) {
            case 'V':
                if (isStatic) {
                    jni.callStaticVoidMethod(vm, dvmClass, method, varArg);
                } else {
                    jni.callVoidMethod(vm, object, method, varArg);
                }
                return null;
            case 'Z':
                return isStatic ? jni.callStaticBooleanMethod(vm, dvmClass, method, varArg) : jni.callBooleanMethod(vm, object, method, varArg);
            case 'B':
                return isStatic ? jni.callStaticByteMethod(vm, dvmClass, method, varArg) : jni.callByteMethod(vm, object, method, varArg);
            case 'C':
                return isStatic ? jni.callStaticCharMethod(vm, dvmClass, method, varArg) : jni.callCharMethod(vm, object, method, varArg);
            case 'S':
                return isStatic ? jni.callStaticShortMethod(vm, dvmClass, method, varArg) : jni.callShortMethod(vm, object, method, varArg);
            case 'I':
                return isStatic ? jni.callStaticIntMethod(vm, dvmClass, method, varArg) : jni.callIntMethod(vm, object, method, varArg);
            case 'J':
                return isStatic ? jni.callStaticLongMethod(vm, dvmClass, method, varArg) : jni.callLongMethod(vm, object, method, varArg);
            case 'F':
                return isStatic ? jni.callStaticFloatMethod(vm, dvmClass, method, varArg) : jni.callFloatMethod(vm, object, method, varArg);
            case 'D':
                return isStatic ? jni.callStaticDoubleMethod(vm, dvmClass, method, varArg) : jni.callDoubleMethod(vm, object, method, varArg);
            default:
                return isStatic ? jni.callStaticObjectMethod(vm, dvmClass, method, varArg) : jni.callObjectMethod(vm, object, method, varArg);
        }
    }

    private DvmObject<?> callObject(DvmObject<?> object, String signature, Object... values) {
        return (DvmObject<?>) call(object, signature, values);
    }

    /** @return the value of an object, which has that class for native code */
    private Object value(String className, DvmObject<?> object) {
        assertEquals(className, object.getObjectType().getClassName());
        return object.getValue();
    }

    private Object string(DvmObject<?> object) {
        return value("java/lang/String", object);
    }

    private void assertThrown(String className, String message, Runnable call) {
        assertNull(vm.getThrowable());
        call.run();
        DvmObject<?> throwable = vm.getThrowable();
        assertEquals(className, throwable.getObjectType().getClassName());
        DvmObject<?> text = callObject(throwable, "java/lang/Throwable->getMessage()Ljava/lang/String;");
        assertEquals(message, text == null ? null : string(text));
        vm.throwException(null);
    }

    private void assertUnsupported(String message, Runnable call) {
        UnsupportedOperationException e = assertThrows(UnsupportedOperationException.class, call::run);
        assertTrue(e.getMessage(), e.getMessage().startsWith(message));
        assertNull(vm.getThrowable());
    }

    private DvmObject<?> field(String className, String name, String type) {
        return vm.jni.getStaticObjectField(vm, vm.resolveClass(className), new DvmField(vm.resolveClass(className), name, type, true));
    }

    @Test
    public void strings() {
        DvmObject<?> builder = callObject(null, "java/lang/StringBuilder-><init>(Ljava/lang/String;)V", "a");
        assertSame(builder, call(builder, "java/lang/StringBuilder->append(Ljava/lang/String;)Ljava/lang/StringBuilder;", "bc"));
        call(builder, "java/lang/StringBuilder->append(I)Ljava/lang/StringBuilder;", -5);
        call(builder, "java/lang/StringBuilder->append(C)Ljava/lang/StringBuilder;", (int) '=');
        call(builder, "java/lang/StringBuilder->append(Z)Ljava/lang/StringBuilder;", 1);
        call(builder, "java/lang/StringBuilder->append(J)Ljava/lang/StringBuilder;", 1L << 40);
        call(builder, "java/lang/StringBuilder->append(D)Ljava/lang/StringBuilder;", 0.5);
        call(builder, "java/lang/StringBuilder->append(F)Ljava/lang/StringBuilder;", 1.25f);
        call(builder, "java/lang/StringBuilder->append(Ljava/lang/Object;)Ljava/lang/StringBuilder;", new Object[]{null});
        assertEquals("abc-5=true10995116277760.51.25null", string(callObject(builder, "java/lang/StringBuilder->toString()Ljava/lang/String;")));
        assertEquals("abc-", string(callObject(builder, "java/lang/StringBuilder->substring(II)Ljava/lang/String;", 0, 4)));

        StringObject text = new StringObject(vm, "a,b\u4e2d,");
        assertArrayEquals(new byte[]{'a', ',', 'b', (byte) 0xd6, (byte) 0xd0, ','}, (byte[]) callObject(text, "java/lang/String->getBytes(Ljava/lang/String;)[B", "GBK").getValue());
        assertArrayEquals("a,b\u4e2d,".getBytes(StandardCharsets.UTF_8), (byte[]) callObject(text, "java/lang/String->getBytes()[B").getValue());
        assertEquals("\u4e2d", string(callObject(null, "java/lang/String-><init>([B)V", "\u4e2d".getBytes(StandardCharsets.UTF_8))));
        assertEquals("b\u4e2d", string(callObject(null, "java/lang/String-><init>([BII)V", "ab\u4e2d,".getBytes(StandardCharsets.UTF_8), 1, 4)));
        DvmObject<?> parts = callObject(text, "java/lang/String->split(Ljava/lang/String;)[Ljava/lang/String;", ",");
        assertEquals("[Ljava/lang/String;", parts.getObjectType().getClassName());
        assertEquals("b\u4e2d", string(((ArrayObject) parts).getValue()[1]));
        assertEquals(2, ((ArrayObject) parts).length());
        assertEquals('b', call(text, "java/lang/String->charAt(I)C", 2));
        assertEquals(3, call(text, "java/lang/String->indexOf(I)I", 0x4e2d));
        assertEquals(true, call(text, "java/lang/String->contains(Ljava/lang/CharSequence;)Z", "b"));
        assertEquals(true, call(text, "java/lang/String->equals(Ljava/lang/Object;)Z", "a,b\u4e2d,"));
        assertEquals(false, call(text, "java/lang/Object->equals(Ljava/lang/Object;)Z", new Object[]{null}));
        assertEquals(text.getValue().hashCode(), call(text, "java/lang/Object->hashCode()I"));
        assertSame(vm.resolveClass("java/lang/String"), call(text, "java/lang/Object->getClass()Ljava/lang/Class;"));

        ArrayObject args = new ArrayObject(DvmInteger.valueOf(vm, 42), new StringObject(vm, "x"));
        assertEquals("00042-x", string(callObject(null, "java/lang/String->format(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;", "%05d-%s", args)));
        assertThrown("java/lang/StringIndexOutOfBoundsException", indexMessage(), () -> assertNull(call(text, "java/lang/String->substring(I)Ljava/lang/String;", 9)));
    }

    /** It differs from one Java to another. */
    private static String indexMessage() {
        try {
            return "a,b\u4e2d,".substring(9);
        } catch (StringIndexOutOfBoundsException e) {
            return e.getMessage();
        }
    }

    /** The text of a phone does not depend on where the host is. */
    @Test
    public void defaultLocale() {
        Locale locale = Locale.getDefault();
        Locale.setDefault(new Locale("tr", "TR"));
        try {
            assertEquals("title", string(callObject(new StringObject(vm, "TITLE"), "java/lang/String->toLowerCase()Ljava/lang/String;")));
            ArrayObject args = new ArrayObject(ProxyDvmObject.createObject(vm, 1.5));
            assertEquals("1.50", string(callObject(null, "java/lang/String->format(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;", "%.2f", args)));
        } finally {
            Locale.setDefault(locale);
        }
    }

    @Test
    public void numbers() {
        assertEquals(-77, call(null, "java/lang/Integer->parseInt(Ljava/lang/String;)I", "-77"));
        assertThrown("java/lang/NumberFormatException", "For input string: \"x\"", () -> assertEquals(0, call(null, "java/lang/Integer->parseInt(Ljava/lang/String;)I", "x")));
        DvmObject<?> number = callObject(null, "java/lang/Integer->valueOf(I)Ljava/lang/Integer;", 9);
        assertEquals(9, value("java/lang/Integer", number));
        assertEquals(9L, call(number, "java/lang/Number->longValue()J"));
        assertEquals(9, vm.jni.getIntField(vm, number, new DvmField(vm.resolveClass("java/lang/Integer"), "value", "I", false)));
        assertEquals((byte) 9, call(number, "java/lang/Integer->byteValue()B"));
        assertEquals((short) 9, call(number, "java/lang/Integer->shortValue()S"));
        assertEquals(9f, call(number, "java/lang/Integer->floatValue()F"));
        assertEquals(2.0, call(null, "java/lang/Math->sqrt(D)D", 4.0));
        assertEquals(true, call(callObject(null, "java/lang/Boolean-><init>(Z)V", 1), "java/lang/Boolean->booleanValue()Z"));
        assertEquals("ff", string(callObject(null, "java/lang/Long->toHexString(J)Ljava/lang/String;", 255L)));
        assertEquals(Integer.MAX_VALUE, vm.jni.getStaticIntField(vm, vm.resolveClass("java/lang/Integer"), new DvmField(vm.resolveClass("java/lang/Integer"), "MAX_VALUE", "I", true)));
        assertSame(vm.resolveClass("java/lang/Integer"), field("java/lang/Integer", "TYPE", "Ljava/lang/Class;"));

        DvmObject<?> big = callObject(null, "java/math/BigInteger-><init>(I[B)V", 1, new byte[]{(byte) 0xff, 0, 1});
        assertEquals("ff0001", string(callObject(big, "java/math/BigInteger->toString(I)Ljava/lang/String;", 16)));
    }

    @Test
    public void collections() {
        DvmObject<?> map = callObject(null, "java/util/HashMap-><init>()V");
        DvmObject<?> own = vm.resolveClass("com/example/Own").newObject("own"); // of the app
        assertNull(call(map, "java/util/HashMap->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", "key", own));
        assertSame(own, call(map, "java/util/Map->get(Ljava/lang/Object;)Ljava/lang/Object;", "key"));
        assertEquals(1, call(map, "java/util/Map->size()I"));
        DvmObject<?> values = callObject(map, "java/util/Map->values()Ljava/util/Collection;");
        assertEquals("java/util/Collection", values.getObjectType().getClassName());
        assertUnsupported("java/lang/Object->toString()", () -> call(values, "java/lang/Object->toString()Ljava/lang/String;")); // it has that of the app

        DvmObject<?> entries = callObject(map, "java/util/HashMap->entrySet()Ljava/util/Set;");
        assertEquals("java/util/Set", entries.getObjectType().getClassName());
        DvmObject<?> iterator = callObject(entries, "java/util/Set->iterator()Ljava/util/Iterator;");
        assertEquals("java/util/Iterator", iterator.getObjectType().getClassName());
        assertEquals(true, call(iterator, "java/util/Iterator->hasNext()Z"));
        DvmObject<?> entry = callObject(iterator, "java/util/Iterator->next()Ljava/lang/Object;");
        assertEquals("java/util/Map$Entry", entry.getObjectType().getClassName());
        assertEquals("key", string(callObject(entry, "java/util/Map$Entry->getKey()Ljava/lang/Object;")));
        assertSame(own, call(entry, "java/util/Map$Entry->getValue()Ljava/lang/Object;"));
        assertThrown("java/util/NoSuchElementException", null, () -> call(iterator, "java/util/Iterator->next()Ljava/lang/Object;"));

        DvmObject<?> list = callObject(null, "java/util/ArrayList-><init>()V");
        assertEquals(true, call(list, "java/util/ArrayList->add(Ljava/lang/Object;)Z", "b"));
        assertEquals(true, call(list, "java/util/List->add(Ljava/lang/Object;)Z", "a"));
        assertEquals(1, call(list, "java/util/List->indexOf(Ljava/lang/Object;)I", "a"));
        call(null, "java/util/Collections->sort(Ljava/util/List;)V", list);
        ArrayObject array = ArrayObject.newStringArray(vm, "1", "2", "3");
        assertSame(array, call(list, "java/util/ArrayList->toArray([Ljava/lang/Object;)[Ljava/lang/Object;", array));
        assertEquals("a", string(array.getValue()[0]));
        assertEquals("b", string(array.getValue()[1]));
        assertNull(array.getValue()[2]);
        assertEquals("[Ljava/lang/Object;", callObject(list, "java/util/ArrayList->toArray()[Ljava/lang/Object;").getObjectType().getClassName());
        assertThrown("java/lang/IndexOutOfBoundsException", listMessage(), () -> call(list, "java/util/ArrayList->get(I)Ljava/lang/Object;", 2));
        assertEquals("a", string(callObject(list, "java/util/ArrayList->remove(I)Ljava/lang/Object;", 0)));
        assertEquals("b", string(callObject(callObject(list, "java/util/ArrayList->iterator()Ljava/util/Iterator;"), "java/util/Iterator->next()Ljava/lang/Object;")));
    }

    private static String listMessage() {
        try {
            return new ArrayList<>(Arrays.asList("a", "b")).get(2);
        } catch (IndexOutOfBoundsException e) {
            return e.getMessage();
        }
    }

    private static final class Own {
    }

    /** What a harness returns of its own. */
    @Test
    public void collectionsOfHarness() {
        DvmObject<?> list = new ArrayListObject(vm, Arrays.asList(new StringObject(vm, "x"), new StringObject(vm, "y")));
        assertEquals("y", string(callObject(list, "java/util/ArrayList->get(I)Ljava/lang/Object;", 1)));
        assertEquals("y", string(callObject(list, "java/util/List->get(I)Ljava/lang/Object;", 1)));
        assertEquals(2, call(list, "java/util/List->size()I"));
        assertEquals(false, call(list, "java/util/ArrayList->isEmpty()Z"));
        // those are no strings for the list
        assertUnsupported("java/util/List->contains(Ljava/lang/Object;)Z", () -> call(list, "java/util/List->contains(Ljava/lang/Object;)Z", "x"));

        Map<String, Object> values = new LinkedHashMap<>();
        values.put("number", 5);
        values.put("list", Collections.singletonList("one"));
        DvmObject<?> map = vm.resolveClass("java/util/Map").newObject(values);
        assertEquals(5, value("java/lang/Integer", callObject(map, "java/util/Map->get(Ljava/lang/Object;)Ljava/lang/Object;", "number")));
        values.put("own", new Own());
        assertEquals("com/github/unidbg/linux/android/dvm/BuiltInJniTest$Own", callObject(map, "java/util/Map->get(Ljava/lang/Object;)Ljava/lang/Object;", "own").getObjectType().getClassName());
        DvmObject<?> inner = callObject(map, "java/util/Map->get(Ljava/lang/Object;)Ljava/lang/Object;", "list");
        assertEquals("one", string(callObject(inner, "java/util/List->get(I)Ljava/lang/Object;", 0)));
        DvmObject<?> keys = callObject(callObject(map, "java/util/Map->keySet()Ljava/util/Set;"), "java/util/Set->toArray()[Ljava/lang/Object;");
        assertEquals("list", string(((ArrayObject) keys).getValue()[1]));

        List<DvmObject<?>> elements = Collections.singletonList(new StringObject(vm, "e"));
        Enumeration enumeration = new Enumeration(vm, elements);
        assertEquals(true, call(enumeration, "java/util/Enumeration->hasMoreElements()Z"));
        assertSame(elements.get(0), call(enumeration, "java/util/Enumeration->nextElement()Ljava/lang/Object;"));
        assertEquals(false, call(enumeration, "java/util/Enumeration->hasMoreElements()Z"));
    }

    @Test
    public void security() throws Exception {
        byte[] data = "The quick brown fox".getBytes(StandardCharsets.UTF_8);
        DvmObject<?> digest = callObject(null, "java/security/MessageDigest->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;", "MD5");
        call(digest, "java/security/MessageDigest->update([B)V", new Object[]{data});
        assertArrayEquals(DigestUtils.md5(data), (byte[]) callObject(digest, "java/security/MessageDigest->digest()[B").getValue());
        assertUnsupported("java/security/MessageDigest->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;: java.security.NoSuchAlgorithmException: NONE",
                () -> call(null, "java/security/MessageDigest->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;", "NONE"));

        DvmObject<?> key = callObject(null, "javax/crypto/spec/SecretKeySpec-><init>([BLjava/lang/String;)V", "0123456789abcdef".getBytes(StandardCharsets.UTF_8), "AES");
        DvmObject<?> iv = callObject(null, "javax/crypto/spec/IvParameterSpec-><init>([B)V", new Object[]{new byte[16]});
        DvmObject<?> cipher = callObject(null, "javax/crypto/Cipher->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;", "AES/CBC/PKCS7Padding");
        call(cipher, "javax/crypto/Cipher->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", 1, key, iv);
        byte[] encrypted = (byte[]) callObject(cipher, "javax/crypto/Cipher->doFinal([B)[B", new Object[]{data}).getValue();
        assertEquals(32, encrypted.length);
        call(cipher, "javax/crypto/Cipher->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", 2, key, iv);
        assertArrayEquals(data, (byte[]) callObject(cipher, "javax/crypto/Cipher->doFinal([B)[B", new Object[]{encrypted}).getValue());
        assertThrown("javax/crypto/IllegalBlockSizeException", "Input length must be multiple of 16 when decrypting with padded cipher",
                () -> assertNull(call(cipher, "javax/crypto/Cipher->doFinal([B)[B", new Object[]{new byte[3]})));

        DvmObject<?> mac = callObject(null, "javax/crypto/Mac->getInstance(Ljava/lang/String;)Ljavax/crypto/Mac;", "HmacSHA256");
        call(mac, "javax/crypto/Mac->init(Ljava/security/Key;)V", key);
        assertEquals(32, ((byte[]) callObject(mac, "javax/crypto/Mac->doFinal([B)[B", new Object[]{data}).getValue()).length);

        // the names of BouncyCastle, which the phone has
        DvmObject<?> generator = callObject(null, "java/security/KeyPairGenerator->getInstance(Ljava/lang/String;)Ljava/security/KeyPairGenerator;", "RSA");
        call(generator, "java/security/KeyPairGenerator->initialize(I)V", 1024);
        DvmObject<?> pair = callObject(generator, "java/security/KeyPairGenerator->generateKeyPair()Ljava/security/KeyPair;");
        DvmObject<?> publicKey = callObject(pair, "java/security/KeyPair->getPublic()Ljava/security/PublicKey;");
        assertEquals("java/security/interfaces/RSAPublicKey", publicKey.getObjectType().getClassName());
        DvmObject<?> privateKey = callObject(pair, "java/security/KeyPair->getPrivate()Ljava/security/PrivateKey;");
        for (String[] names : new String[][]{{"RSA/None/PKCS1Padding", "RSA/ECB/PKCS1Padding"}, {"RSA/ECB/PKCS1Padding", "RSA/None/PKCS1Padding"},
                {"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA/None/OAEPWithSHA-256AndMGF1Padding"}}) {
            DvmObject<?> rsa = callObject(null, "javax/crypto/Cipher->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;", names[0]);
            call(rsa, "javax/crypto/Cipher->init(ILjava/security/Key;)V", 1, publicKey);
            DvmObject<?> secret = callObject(rsa, "javax/crypto/Cipher->doFinal([B)[B", new Object[]{data});
            rsa = callObject(null, "javax/crypto/Cipher->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;", names[1]);
            call(rsa, "javax/crypto/Cipher->init(ILjava/security/Key;)V", 2, privateKey);
            assertArrayEquals(data, (byte[]) callObject(rsa, "javax/crypto/Cipher->doFinal([B)[B", secret).getValue());
            if (names[0].contains("OAEP")) { // with one digest for all of it
                Cipher host = Cipher.getInstance("RSA/ECB/OAEPPadding");
                host.init(Cipher.DECRYPT_MODE, (Key) privateKey.getValue(), new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
                assertArrayEquals(data, host.doFinal((byte[]) secret.getValue()));
            }
        }
    }

    /** As the check of the signature of an app does it. */
    @Test
    public void signature() throws Exception {
        DvmObject<?> application = callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;");
        DvmObject<?> name = callObject(application, "android/content/Context->getPackageName()Ljava/lang/String;");
        assertEquals("com.github.unidbg.noresources", string(name));
        DvmObject<?> manager = callObject(application, "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;");
        DvmObject<?> info = callObject(manager, "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;", name, 0x40);
        DvmClass type = vm.resolveClass("android/content/pm/PackageInfo");
        assertEquals("com.github.unidbg.noresources", string(vm.jni.getObjectField(vm, info, new DvmField(type, "packageName", "Ljava/lang/String;", false))));
        ArrayObject signatures = (ArrayObject) vm.jni.getObjectField(vm, info, new DvmField(type, "signatures", "[Landroid/content/pm/Signature;", false));
        assertEquals("[Landroid/content/pm/Signature;", signatures.getObjectType().getClassName());
        DvmObject<?> encoded = callObject(signatures.getValue()[0], "android/content/pm/Signature->toByteArray()[B");
        assertEquals(Hex.encodeHexString((byte[]) encoded.getValue()), string(callObject(signatures.getValue()[0], "android/content/pm/Signature->toCharsString()Ljava/lang/String;")));

        DvmObject<?> stream = callObject(null, "java/io/ByteArrayInputStream-><init>([B)V", encoded);
        for (String x509 : new String[]{"X509", "X.509"}) {
            call(stream, "java/io/ByteArrayInputStream->reset()V");
            DvmObject<?> factory = callObject(null, "java/security/cert/CertificateFactory->getInstance(Ljava/lang/String;)Ljava/security/cert/CertificateFactory;", x509);
            DvmObject<?> certificate = callObject(factory, "java/security/cert/CertificateFactory->generateCertificate(Ljava/io/InputStream;)Ljava/security/cert/Certificate;", stream);
            assertEquals("java/security/cert/X509Certificate", certificate.getObjectType().getClassName());
            assertArrayEquals((byte[]) encoded.getValue(), (byte[]) callObject(certificate, "java/security/cert/Certificate->getEncoded()[B").getValue());
            DvmObject<?> subject = callObject(certificate, "java/security/cert/X509Certificate->getSubjectX500Principal()Ljavax/security/auth/x500/X500Principal;");
            assertEquals("CN=Android Debug,O=Android,C=US", string(callObject(subject, "javax/security/auth/x500/X500Principal->getName()Ljava/lang/String;")));
            // that text is one of the phone
            DvmObject<?> principal = callObject(certificate, "java/security/cert/X509Certificate->getSubjectDN()Ljava/security/Principal;");
            assertEquals("java/security/Principal", principal.getObjectType().getClassName());
            assertUnsupported("java/security/Principal->getName()", () -> call(principal, "java/security/Principal->getName()Ljava/lang/String;"));
            assertUnsupported("java/lang/Object->toString()", () -> call(certificate, "java/lang/Object->toString()Ljava/lang/String;"));
        }
    }

    @Test
    public void otherClasses() {
        DvmObject<?> uuid = callObject(null, "java/util/UUID->nameUUIDFromBytes([B)Ljava/util/UUID;", new Object[]{new byte[]{1}});
        assertEquals("55a54008-ad1b-3589-aa21-0d2629c1df41", string(callObject(uuid, "java/util/UUID->toString()Ljava/lang/String;")));
        DvmObject<?> output = callObject(null, "java/io/ByteArrayOutputStream-><init>()V");
        DvmObject<?> gzip = callObject(null, "java/util/zip/GZIPOutputStream-><init>(Ljava/io/OutputStream;)V", output);
        call(gzip, "java/io/OutputStream->write([B)V", new Object[]{new byte[1000]});
        call(gzip, "java/util/zip/GZIPOutputStream->close()V");
        DvmObject<?> input = callObject(null, "java/util/zip/GZIPInputStream-><init>(Ljava/io/InputStream;)V",
                callObject(null, "java/io/ByteArrayInputStream-><init>([B)V", callObject(output, "java/io/ByteArrayOutputStream->toByteArray()[B")));
        byte[] buffer = new byte[10];
        Arrays.fill(buffer, (byte) 1);
        assertEquals(10, call(input, "java/io/InputStream->read([B)I", new ByteArray(vm, buffer)));
        assertArrayEquals(new byte[10], buffer);
        assertEquals("a+b%2F", string(callObject(null, "java/net/URLEncoder->encode(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "a b/", "UTF-8")));
        assertEquals("en", string(callObject(field("java/util/Locale", "US", "Ljava/util/Locale;"), "java/util/Locale->getLanguage()Ljava/lang/String;")));
        assertEquals(Locale.getDefault(), callObject(null, "java/util/Locale->getDefault()Ljava/util/Locale;").getValue());
        assertEquals(86400000L, call(callObject(null, "java/util/Date-><init>(J)V", 86400000L), "java/util/Date->getTime()J"));
        DvmObject<?> thrown = vm.resolveClass("java/lang/IllegalStateException").newObject("why"); // as ThrowNew makes it
        assertEquals("java.lang.IllegalStateException: why", string(callObject(thrown, "java/lang/Throwable->toString()Ljava/lang/String;")));
        assertNull(call(thrown, "java/lang/Throwable->getCause()Ljava/lang/Throwable;"));
        assertEquals("text", string(callObject(callObject(null, "java/lang/RuntimeException-><init>(Ljava/lang/String;)V", "text"), "java/lang/RuntimeException->getMessage()Ljava/lang/String;")));
    }

    /** AllocObject gives an object, and the constructor of it is called later. */
    @Test
    public void constructorOfAllocatedObject() {
        DvmClass type = vm.resolveClass("java/util/ArrayList");
        DvmObject<?> list = vm.jni.allocObject(vm, type, "java/util/ArrayList->allocObject");
        call(list, "java/util/ArrayList-><init>(I)V", 5);
        call(list, "java/util/ArrayList->add(Ljava/lang/Object;)Z", "e");
        assertEquals(1, call(list, "java/util/ArrayList->size()I"));
        DvmObject<?> number = vm.jni.allocObject(vm, vm.resolveClass("java/lang/Long"), "java/lang/Long->allocObject"); // which has none without arguments
        call(number, "java/lang/Long-><init>(J)V", 7L);
        assertEquals(7L, call(number, "java/lang/Long->longValue()J"));
        assertEquals("{}", string(callObject(vm.jni.allocObject(vm, vm.resolveClass("java/util/HashMap"), "java/util/HashMap->allocObject"), "java/util/HashMap->toString()Ljava/lang/String;")));

        DvmObject<?> own = vm.resolveClass("com/example/Own").newObject(null);
        call(own, "java/lang/Object-><init>()V"); // from the constructor of the class
        assertNull(own.getValue());
        assertUnsupported("com/example/Own->allocObject", () -> vm.jni.allocObject(vm, vm.resolveClass("com/example/Own"), "com/example/Own->allocObject"));
    }

    /** A harness has to answer them. */
    @Test
    public void unsupported() {
        DvmObject<?> own = vm.resolveClass("com/example/Own").newObject("own");
        assertUnsupported("com/example/Own->run()V", () -> call(own, "com/example/Own->run()V"));
        assertUnsupported("java/lang/Object->toString()Ljava/lang/String;", () -> call(own, "java/lang/Object->toString()Ljava/lang/String;"));
        assertUnsupported("java/lang/Object->hashCode()I", () -> call(own, "java/lang/Object->hashCode()I"));
        assertEquals("com/example/Own", ((DvmClass) call(own, "java/lang/Object->getClass()Ljava/lang/Class;")).getClassName());
        assertUnsupported("java/lang/StringBuilder->append(Ljava/lang/Object;)Ljava/lang/StringBuilder;",
                () -> call(callObject(null, "java/lang/StringBuilder-><init>()V"), "java/lang/StringBuilder->append(Ljava/lang/Object;)Ljava/lang/StringBuilder;", own));
        assertUnsupported("java/lang/Runtime->getRuntime()Ljava/lang/Runtime;", () -> call(null, "java/lang/Runtime->getRuntime()Ljava/lang/Runtime;"));
        assertUnsupported("java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String; of user.home",
                () -> call(null, "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", "user.home"));
        assertUnsupported("java/lang/String->missing()V", () -> call(new StringObject(vm, ""), "java/lang/String->missing()V"));
        assertUnsupported("android/os/Build->NEWER:Ljava/lang/String;", () -> field("android/os/Build", "NEWER", "Ljava/lang/String;"));
        assertUnsupported("android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo; of com.other",
                () -> call(vm.resolveClass("android/content/pm/PackageManager").newObject(null), "android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;", "com.other", 0));
    }

    private String path(DvmObject<?> context, String method, Object... args) {
        return (String) string(callObject(callObject(context, method, args), "java/io/File->getAbsolutePath()Ljava/lang/String;"));
    }

    @Test
    public void context() throws IOException {
        for (int sdk : new int[]{19, 23, 36}) {
            open(sdk, sdk > 19);
            DvmObject<?> application = callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;");
            DvmClass context = vm.resolveClass("android/content/Context");
            DvmObject<?> activity = vm.resolveClass("com/example/Main", vm.resolveClass("android/app/Activity", context)).newObject(null);
            assertSame(application, call(activity, "com/example/Main->getApplicationContext()Landroid/content/Context;"));
            assertSame(application, call(callObject(null, "android/app/ActivityThread->currentActivityThread()Landroid/app/ActivityThread;"), "android/app/ActivityThread->getApplication()Landroid/app/Application;"));
            String data = (sdk == 19 ? "/data/data/" : "/data/user/0/") + "com.github.unidbg.noresources";
            assertEquals(data + "/files", path(activity, "android/content/Context->getFilesDir()Ljava/io/File;"));
            assertEquals(data + "/cache", path(application, "android/app/Application->getCacheDir()Ljava/io/File;"));
            assertEquals(data + "/app_own", path(activity, "com/example/Main->getDir(Ljava/lang/String;I)Ljava/io/File;", "own", 0));
            assertEquals("/storage/emulated/0/Android/data/com.github.unidbg.noresources/files", path(application, "android/content/Context->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;", new Object[]{null}));
            for (String name : new String[]{"/data/data/", "/data/user/0/"}) { // either name leads there
                DvmObject<?> file = callObject(null, "java/io/File-><init>(Ljava/lang/String;Ljava/lang/String;)V", name + "com.github.unidbg.noresources", "files");
                assertEquals(true, call(file, "java/io/File->exists()Z"));
                assertEquals(false, call(callObject(null, "java/io/File-><init>(Ljava/io/File;Ljava/lang/String;)V", file, "none"), "java/io/File->exists()Z"));
            }
            DvmObject<?> info = callObject(activity, "com/example/Main->getApplicationInfo()Landroid/content/pm/ApplicationInfo;");
            DvmClass type = vm.resolveClass("android/content/pm/ApplicationInfo");
            assertEquals(data, string(vm.jni.getObjectField(vm, info, new DvmField(type, "dataDir", "Ljava/lang/String;", false))));
            assertEquals(10100, vm.jni.getIntField(vm, info, new DvmField(type, "uid", "I", false)));
            assertEquals("com.github.unidbg.noresources", string(callObject(null, "android/app/ActivityThread->currentProcessName()Ljava/lang/String;")));

            DvmObject<?> file = callObject(null, "java/io/File-><init>(Ljava/lang/String;)V", "a/b.txt");
            assertEquals("a/b.txt", string(callObject(file, "java/io/File->getPath()Ljava/lang/String;")));
            assertEquals("b.txt", string(callObject(file, "java/io/File->getName()Ljava/lang/String;")));
            assertEquals("/a/b.txt", string(callObject(file, "java/io/File->getAbsolutePath()Ljava/lang/String;")));
            DvmObject<?> parent = callObject(file, "java/io/File->getParentFile()Ljava/io/File;");
            assertEquals("a", string(callObject(parent, "java/io/File->toString()Ljava/lang/String;")));
            assertNull(call(parent, "java/io/File->getParent()Ljava/lang/String;"));
        }
    }

    @Test
    public void preferences() throws IOException {
        String prefs = "data/data/com.github.unidbg.noresources/shared_prefs/";
        File root = app.getEmulator().getFileSystem().getRootDir();
        String xml = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"token\">a &lt;b&gt; \u4e2d&#10;</string>\n" +
                "    <int name=\"count\" value=\"-3\" />\n    <long name=\"time\" value=\"1099511627776\" />\n    <float name=\"rate\" value=\"0.5\" />\n" +
                "    <boolean name=\"on\" value=\"true\" />\n    <set name=\"names\">\n        <string>x</string>\n        <string>y</string>\n    </set>\n</map>\n";
        FileUtils.writeStringToFile(new File(root, prefs + "phone.xml"), xml, StandardCharsets.UTF_8); // one of a phone
        DvmObject<?> application = callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;");
        DvmObject<?> phone = callObject(application, "android/content/Context->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;", "phone", 0);
        assertSame(phone, call(application, "android/content/Context->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;", "phone", 0));
        assertEquals("a <b> \u4e2d\n", string(callObject(phone, "android/content/SharedPreferences->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "token", null)));
        assertEquals("else", string(callObject(phone, "android/content/SharedPreferences->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "none", "else")));
        assertEquals(-3, call(phone, "android/app/SharedPreferencesImpl->getInt(Ljava/lang/String;I)I", "count", 0)); // of its class
        assertEquals(1L << 40, call(phone, "android/content/SharedPreferences->getLong(Ljava/lang/String;J)J", "time", 0L));
        assertEquals(7L, call(phone, "android/content/SharedPreferences->getLong(Ljava/lang/String;J)J", "none", 7L));
        assertEquals(0.5f, call(phone, "android/content/SharedPreferences->getFloat(Ljava/lang/String;F)F", "rate", 0f));
        assertEquals(true, call(phone, "android/content/SharedPreferences->getBoolean(Ljava/lang/String;Z)Z", "on", 0));
        assertEquals(true, call(phone, "android/content/SharedPreferences->getBoolean(Ljava/lang/String;Z)Z", "none", 1));
        assertEquals(false, call(phone, "android/content/SharedPreferences->contains(Ljava/lang/String;)Z", "none"));
        DvmObject<?> names = callObject(phone, "android/content/SharedPreferences->getStringSet(Ljava/lang/String;Ljava/util/Set;)Ljava/util/Set;", "names", null);
        assertEquals(true, call(names, "java/util/Set->contains(Ljava/lang/Object;)Z", "y"));
        assertEquals(6, call(callObject(phone, "android/content/SharedPreferences->getAll()Ljava/util/Map;"), "java/util/Map->size()I"));

        DvmObject<?> editor = callObject(phone, "android/content/SharedPreferences->edit()Landroid/content/SharedPreferences$Editor;");
        assertSame(editor, call(editor, "android/content/SharedPreferences$Editor->putInt(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;", "count", 4));
        call(editor, "android/content/SharedPreferences$Editor->remove(Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;", "time");
        assertEquals(-3, call(phone, "android/content/SharedPreferences->getInt(Ljava/lang/String;I)I", "count", 0));
        assertEquals(true, call(editor, "android/content/SharedPreferences$Editor->commit()Z"));
        assertEquals(4, call(phone, "android/content/SharedPreferences->getInt(Ljava/lang/String;I)I", "count", 0));
        assertEquals(xml.replace("-3", "4").replace("    <long name=\"time\" value=\"1099511627776\" />\n", ""), FileUtils.readFileToString(new File(root, prefs + "phone.xml"), StandardCharsets.UTF_8));

        DvmObject<?> usual = callObject(null, "android/preference/PreferenceManager->getDefaultSharedPreferences(Landroid/content/Context;)Landroid/content/SharedPreferences;", application);
        editor = callObject(usual, "android/content/SharedPreferences->edit()Landroid/content/SharedPreferences$Editor;");
        call(editor, "android/content/SharedPreferences$Editor->clear()Landroid/content/SharedPreferences$Editor;");
        call(editor, "android/content/SharedPreferences$Editor->apply()V");
        File file = new File(root, prefs + "com.github.unidbg.noresources_preferences.xml");
        assertEquals("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map />\n", FileUtils.readFileToString(file, StandardCharsets.UTF_8));
    }

    @Test
    public void threads() {
        DvmObject<?> thread = callObject(null, "java/lang/Thread->currentThread()Ljava/lang/Thread;");
        assertSame(thread, call(null, "java/lang/Thread->currentThread()Ljava/lang/Thread;"));
        assertEquals("main", string(callObject(thread, "java/lang/Thread->getName()Ljava/lang/String;")));
        assertEquals("dalvik/system/PathClassLoader", callObject(thread, "java/lang/Thread->getContextClassLoader()Ljava/lang/ClassLoader;").getObjectType().getClassName());
        assertUnsupported("java/lang/Thread->getStackTrace()", () -> call(thread, "java/lang/Thread->getStackTrace()[Ljava/lang/StackTraceElement;"));
    }

    @Test
    public void classes() {
        DvmObject<?> loader = callObject(callObject(null, "android/app/ActivityThread->currentApplication()Landroid/app/Application;"), "android/content/Context->getClassLoader()Ljava/lang/ClassLoader;");
        assertSame(vm.resolveClass("com/example/Own"), call(loader, "java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;", "com.example.Own"));
        assertSame(vm.resolveClass("com/example/Own"), call(null, "java/lang/Class->forName(Ljava/lang/String;)Ljava/lang/Class;", "com.example.Own"));
        vm.addNotFoundClass("com/example/Missing");
        assertThrown("java/lang/ClassNotFoundException", "com.example.Missing", () -> assertNull(call(loader, "java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;", "com.example.Missing")));
        DvmClass inner = vm.resolveClass("com/example/Own$Inner");
        assertEquals("com.example.Own$Inner", string(callObject(inner, "java/lang/Class->getName()Ljava/lang/String;")));
        assertEquals("Inner", string(callObject(inner, "java/lang/Class->getSimpleName()Ljava/lang/String;")));
    }

    private String build(String className, String name) {
        return (String) string(field(className, name, "Ljava/lang/String;"));
    }

    @Test
    public void build() throws IOException {
        String[][] expected = {{"19", "4.4", "armeabi-v7a"}, {"23", "6.0", "arm64-v8a"}, {"36", "16", "arm64-v8a"}};
        for (String[] version : expected) {
            int sdk = Integer.parseInt(version[0]);
            open(sdk, sdk > 19);
            DvmClass type = vm.resolveClass("android/os/Build$VERSION");
            assertEquals(sdk, vm.jni.getStaticIntField(vm, type, new DvmField(type, "SDK_INT", "I", true)));
            assertEquals(version[0], build("android/os/Build$VERSION", "SDK"));
            assertTrue(build("android/os/Build$VERSION", "RELEASE").startsWith(version[1]));
            assertEquals(version[2], build("android/os/Build", "CPU_ABI"));
            for (String name : new String[]{"MODEL", "BRAND", "MANUFACTURER", "DEVICE", "PRODUCT", "ID", "FINGERPRINT", "TYPE", "TAGS", "HARDWARE", "BOARD"}) {
                String value = build("android/os/Build", name);
                assertFalse(name, value.isEmpty());
            }
            String agent = (String) string(callObject(null, "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", "http.agent"));
            assertTrue(agent, agent.startsWith("Dalvik/" + (sdk == 19 ? "1.6.0" : "2.1.0") + " (Linux; U; Android " + version[1]));
            assertNull(call(null, "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", "http.proxyHost"));
            assertEquals("The Android Project", string(callObject(null, "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;", "java.vendor")));

            app.setPropertyProvider(key -> "ro.product.model".equals(key) ? "Own" : null);
            assertEquals("Own", build("android/os/Build", "MODEL"));
            assertEquals("Own", string(callObject(null, "android/os/SystemProperties->get(Ljava/lang/String;)Ljava/lang/String;", "ro.product.model")));
            assertEquals("else", string(callObject(null, "android/os/SystemProperties->get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "ro.none", "else")));
            assertTrue(build("android/os/Build$VERSION", "RELEASE").startsWith(version[1])); // the others stay
        }
    }

    @Test
    public void base64() {
        byte[] data = new byte[60];
        Arrays.fill(data, (byte) 0xfb);
        String text = (String) string(callObject(null, "android/util/Base64->encodeToString([BI)Ljava/lang/String;", data, 0));
        assertEquals("+/v7", text.substring(0, 4));
        assertEquals('\n', text.charAt(76));
        assertEquals("+/v7\n", text.substring(77));
        String crlf = (String) string(callObject(null, "android/util/Base64->encodeToString([BI)Ljava/lang/String;", new byte[1], 4));
        assertEquals("AA==\r\n", crlf);
        assertEquals("", string(callObject(null, "android/util/Base64->encodeToString([BI)Ljava/lang/String;", new byte[0], 0)));
        assertArrayEquals("-_v7-w".getBytes(StandardCharsets.UTF_8), (byte[]) callObject(null, "android/util/Base64->encode([BI)[B", Arrays.copyOf(data, 4), 1 | 2 | 8).getValue());
        assertArrayEquals(Arrays.copyOf(data, 4), (byte[]) callObject(null, "android/util/Base64->decode(Ljava/lang/String;I)[B", " -_v\n7-w", 8).getValue());
        assertArrayEquals(data, (byte[]) callObject(null, "android/util/Base64->decode([BI)[B", text.getBytes(StandardCharsets.UTF_8), 0).getValue());
        assertThrown("java/lang/IllegalArgumentException", "bad base-64", () -> assertNull(call(null, "android/util/Base64->decode(Ljava/lang/String;I)[B", "A", 0)));
    }

    @Test
    public void clocks() {
        long now = System.currentTimeMillis();
        long time = (Long) call(null, "java/lang/System->currentTimeMillis()J");
        assertTrue(Math.abs(time - now) < 5000);
        long elapsed = (Long) call(null, "android/os/SystemClock->elapsedRealtime()J");
        long nanos = (Long) call(null, "java/lang/System->nanoTime()J");
        assertTrue(Math.abs(nanos / 1000000 - elapsed) < 5000);
        assertNotSame(0, elapsed);
    }

}
