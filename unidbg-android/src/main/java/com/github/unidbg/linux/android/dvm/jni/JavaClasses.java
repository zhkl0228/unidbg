package com.github.unidbg.linux.android.dvm.jni;

import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmMethod;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.Shorty;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The classes of Java itself that do the same on a phone as on the host, which runs them: strings, numbers, collections,
 * streams in memory, digests and ciphers, and org.json, which only Android has. What tells of the machine is not among them, like System.getProperty, the default
 * Locale or a file, as the answer of the host is not the one of the phone.
 */
public final class JavaClasses {

    private static final Logger log = LoggerFactory.getLogger(JavaClasses.class);

    /**
     * The methods of each class: a name, one with its types, or none for all of them.
     */
    private static final Map<String, List<String>> CLASSES = new HashMap<>();

    private static void add(String classPackage, String... names) {
        for (String name : names) {
            CLASSES.put(classPackage + name, Collections.emptyList());
        }
    }

    static {
        add("java/lang/", "Object", "String", "CharSequence", "StringBuilder", "StringBuffer", "Number", "Byte", "Short", "Integer", "Long",
                "Float", "Double", "Boolean", "Character", "Math", "StrictMath", "Comparable", "Iterable");
        add("java/math/", "BigInteger", "BigDecimal", "MathContext", "RoundingMode");
        add("java/util/", "Collection", "List", "Set", "SortedSet", "NavigableSet", "Map", "SortedMap", "NavigableMap", "Queue", "Deque",
                "Iterator", "ListIterator", "Enumeration", "Comparator", "AbstractCollection", "AbstractList", "AbstractSet", "AbstractMap",
                "ArrayList", "LinkedList", "ArrayDeque", "PriorityQueue", "Vector", "Stack", "HashSet", "LinkedHashSet", "TreeSet",
                "Dictionary", "HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "Properties", "IdentityHashMap", "Arrays", "Collections",
                "Objects", "BitSet", "Random", "UUID", "StringTokenizer", "Base64");
        add("java/util/concurrent/", "ConcurrentMap", "ConcurrentHashMap", "ConcurrentLinkedQueue", "CopyOnWriteArrayList");
        add("java/util/concurrent/atomic/", "AtomicBoolean", "AtomicInteger", "AtomicLong", "AtomicReference");
        add("java/util/regex/", "Pattern", "Matcher", "MatchResult");
        add("java/util/zip/", "Checksum", "CRC32", "Adler32", "Inflater", "Deflater", "InflaterInputStream", "DeflaterOutputStream",
                "GZIPInputStream", "GZIPOutputStream", "ZipEntry", "ZipInputStream", "ZipOutputStream");
        add("java/io/", "Closeable", "Flushable", "InputStream", "OutputStream", "Reader", "Writer", "ByteArrayInputStream",
                "ByteArrayOutputStream", "FilterInputStream", "FilterOutputStream", "BufferedInputStream", "BufferedOutputStream",
                "DataInput", "DataOutput", "DataInputStream", "DataOutputStream", "InputStreamReader", "OutputStreamWriter",
                "BufferedReader", "BufferedWriter", "StringReader", "StringWriter", "CharArrayReader", "CharArrayWriter",
                "FileInputStream", "FileOutputStream", "FileReader", "FileWriter");
        add("java/net/", "URI", "URLEncoder", "URLDecoder");
        add("java/nio/", "Buffer", "ByteOrder", "ByteBuffer", "CharBuffer", "ShortBuffer", "IntBuffer", "LongBuffer", "FloatBuffer", "DoubleBuffer");
        add("java/nio/charset/", "Charset", "StandardCharsets");
        add("java/security/", "MessageDigest", "Signature", "Key", "PublicKey", "PrivateKey", "KeyPair", "KeyFactory", "KeyPairGenerator",
                "SecureRandom", "DigestInputStream", "DigestOutputStream");
        add("java/security/cert/", "Certificate", "X509Certificate", "CertificateFactory");
        add("java/security/interfaces/", "RSAKey", "RSAPublicKey", "RSAPrivateKey", "RSAPrivateCrtKey", "ECKey", "ECPublicKey", "ECPrivateKey");
        add("java/security/spec/", "KeySpec", "EncodedKeySpec", "X509EncodedKeySpec", "PKCS8EncodedKeySpec", "RSAPublicKeySpec",
                "RSAPrivateKeySpec", "RSAPrivateCrtKeySpec", "AlgorithmParameterSpec", "ECGenParameterSpec", "ECPoint");
        add("javax/crypto/", "Cipher", "Mac", "SecretKey", "KeyGenerator", "SecretKeyFactory", "CipherInputStream", "CipherOutputStream");
        add("javax/crypto/spec/", "SecretKeySpec", "IvParameterSpec", "GCMParameterSpec", "PBEKeySpec", "PBEParameterSpec", "DESKeySpec", "DESedeKeySpec");
        add("org/json/", "JSONObject", "JSONArray", "JSONTokener", "JSONStringer");

        CLASSES.put("java/lang/System", Collections.singletonList("arraycopy"));
        CLASSES.put("java/util/Date", Arrays.asList("<init>()V", "<init>(J)V", "getTime", "setTime", "after", "before", "compareTo", "equals", "hashCode"));
        CLASSES.put("java/util/Locale", Arrays.asList("<init>", "getLanguage", "getCountry", "getVariant", "toString", "toLanguageTag", "forLanguageTag", "equals", "hashCode"));
        CLASSES.put("javax/security/auth/x500/X500Principal", Arrays.asList("<init>", "getName", "getEncoded", "equals"));
        CLASSES.put("java/util/concurrent/TimeUnit", Arrays.asList("toNanos", "toMicros", "toMillis", "toSeconds", "toMinutes", "toHours", "toDays", "convert"));
    }

    /**
     * Those of any exception.
     */
    private static final List<String> THROWABLE = Arrays.asList("<init>", "getMessage", "getLocalizedMessage", "toString", "getCause", "initCause");

    /**
     * What tells of the machine in the classes that have all of their methods, or has another format or other numbers there. The
     * files of the constructors are those of the guest, which are not opened here.
     */
    private static final Set<String> HOST_METHODS = new HashSet<>(Arrays.asList(
            "java/io/FileInputStream-><init>", "java/io/FileOutputStream-><init>", "java/io/FileReader-><init>", "java/io/FileWriter-><init>",
            "java/lang/Boolean->getBoolean", "java/lang/Integer->getInteger", "java/lang/Long->getLong",
            "java/nio/charset/Charset->defaultCharset", "java/nio/charset/Charset->availableCharsets",
            "java/security/SecureRandom->getInstance", "java/security/SecureRandom->getAlgorithm"));

    /**
     * They take the default charset of the host. That of every phone is UTF-8, which the same method takes as its last argument.
     */
    private static final Set<String> WITH_CHARSET = new HashSet<>(Arrays.asList(
            "java/lang/String-><init>([B)V", "java/lang/String-><init>([BII)V", "java/lang/String->getBytes()[B",
            "java/io/InputStreamReader-><init>(Ljava/io/InputStream;)V", "java/io/OutputStreamWriter-><init>(Ljava/io/OutputStream;)V"));

    /**
     * As those, but there is no such method for them.
     */
    private static final Set<String> DEFAULT_CHARSET = new HashSet<>(Arrays.asList(
            "java/io/ByteArrayOutputStream->toString()Ljava/lang/String;", "java/net/URLEncoder->encode(Ljava/lang/String;)Ljava/lang/String;",
            "java/net/URLDecoder->decode(Ljava/lang/String;)Ljava/lang/String;"));

    /**
     * They take the default locale, which only matters for one that has digits or letters of its own.
     */
    private static final Set<String> WITH_LOCALE = new HashSet<>(Arrays.asList(
            "java/lang/String->format(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;",
            "java/lang/String->toLowerCase()Ljava/lang/String;", "java/lang/String->toUpperCase()Ljava/lang/String;"));

    private JavaClasses() {
    }

    private static final String JSON = "org.json.";
    private static final String JSON_CLASSES = JSONObject.class.getPackage().getName() + ".";

    /**
     * Finds the classes of Java, and those of Android that are here.
     */
    private static final ClassLoader LOADER = new ClassLoader(null) {
        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            if (name.startsWith(JSON)) {
                return Class.forName(JSON_CLASSES + name.substring(JSON.length()), false, JavaClasses.class.getClassLoader());
            }
            throw new ClassNotFoundException(name);
        }
    };

    /**
     * @return the name that the guest knows a class by
     */
    static String getGuestName(Class<?> type) {
        String name = type.getName();
        return (name.startsWith(JSON_CLASSES) ? JSON + name.substring(JSON_CLASSES.length()) : name).replace('.', '/');
    }

    private static Class<?> load(DvmClass dvmClass) {
        try {
            String name = dvmClass.getName();
            return name.startsWith(JSON) ? LOADER.loadClass(name) : Class.forName(name, false, null); // which has arrays as well
        } catch (ClassNotFoundException e) {
            return null;
        }
    }

    private static List<String> getMethods(DvmClass dvmClass) {
        String className = dvmClass.getClassName();
        int nested = className.indexOf('$');
        List<String> methods = CLASSES.get(nested == -1 ? className : className.substring(0, nested));
        if (methods != null) {
            return methods;
        }
        return isThrowable(load(dvmClass)) ? THROWABLE : null;
    }

    private static boolean isThrowable(Class<?> type) {
        return type != null && Throwable.class.isAssignableFrom(type);
    }

    /**
     * @return whether it is one of the classes, some of whose methods may be missing still
     */
    public static boolean has(DvmClass dvmClass) {
        return getMethods(dvmClass) != null;
    }

    /**
     * @return a new object of one of the classes, whose constructor native code calls later. A harness may answer that call and
     * do nothing in it, so the object is as the constructor without arguments makes it, if there is one.
     */
    public static DvmObject<?> allocate(DvmClass dvmClass) {
        Object value = null;
        try {
            value = load(dvmClass).getConstructor().newInstance();
        } catch (NoSuchMethodException e) {
            log.debug("{} has no such constructor", dvmClass);
        } catch (ReflectiveOperationException e) {
            throw new UnsupportedOperationException(dvmClass.getClassName(), e);
        }
        return dvmClass.newObject(value);
    }

    private static boolean has(DvmMethod method) {
        List<String> methods = getMethods(method.getDvmClass());
        String name = method.getMethodName();
        return methods != null && (methods.isEmpty() || methods.contains(name) || methods.contains(name + method.getArgs())) &&
                !HOST_METHODS.contains(method.getDvmClass().getClassName() + "->" + name);
    }

    /**
     * Calls a method, or a constructor.
     *
     * @param object null for a static method and a constructor
     * @return the object, or the boxed value of a primitive type. It is null or 0 when the method threw an exception, which is
     * pending then
     * @throws UnsupportedOperationException with the signature, for a method that is none of these classes, or that the host
     *                                       cannot answer
     */
    public static Object call(BaseVM vm, DvmObject<?> object, DvmMethod method, VarArg varArg) {
        Class<?> type = has(method) ? load(method.getDvmClass()) : null;
        if (type == null) {
            throw new UnsupportedOperationException(method.getSignature());
        }
        if (object != null && object.getValue() instanceof String && (isThrowable(type) || isThrowable(load(object.getObjectType())))) {
            return callThrowable(vm, object, method);
        }
        if (DEFAULT_CHARSET.contains(method.getSignature()) && !StandardCharsets.UTF_8.equals(Charset.defaultCharset())) {
            throw new UnsupportedOperationException(method.getSignature() + ": UTF-8 is not the default charset of the host");
        }
        try {
            return new Call(vm, object, method, varArg).invoke(type);
        } catch (NoSuchMethodException | IllegalAccessException | InstantiationException e) {
            throw unsupported(method, e);
        }
    }

    private static boolean isPublic(Class<?> type) {
        Class<?> outer = type.getDeclaringClass();
        return Modifier.isPublic(type.getModifiers()) && (type.getName().startsWith("java.") || type.getName().startsWith("javax.") || type.getName().startsWith(JSON_CLASSES)) && (outer == null || isPublic(outer));
    }

    private static void addInterfaces(Set<Class<?>> classes, Class<?> type) {
        for (Class<?> c : type.getInterfaces()) {
            classes.add(c);
            addInterfaces(classes, c);
        }
    }

    /**
     * @return the class with those that it inherits from, the nearest first
     */
    private static Set<Class<?>> getClasses(Class<?> type) {
        Set<Class<?>> classes = new LinkedHashSet<>();
        for (Class<?> c = type; c != null; c = c.getSuperclass()) {
            classes.add(c);
            addInterfaces(classes, c);
        }
        classes.remove(Object.class);
        return classes;
    }

    /**
     * @return whether Java has it, and not a harness
     */
    private static boolean isOfHost(Class<?> type) {
        ClassLoader loader = type.getClassLoader();
        return loader == null || loader == ClassLoader.getSystemClassLoader().getParent();
    }

    /**
     * @param declared what the method returns, or the field has
     * @return the class to show of an object. Those that are not public have other names on another host, so it is the public
     * one that the object is used as
     */
    private static Class<?> getType(Class<?> type, Class<?> declared) {
        if (!isOfHost(type)) {
            return type;
        }
        for (boolean isInterface : new boolean[]{declared.isInterface(), true}) {
            for (Class<?> c : getClasses(type)) {
                if (isPublic(c) && declared.isAssignableFrom(c) && (c == type || c.isInterface() == isInterface)) {
                    return c;
                }
            }
        }
        return declared;
    }

    /**
     * @param type the class that native code sees, one of Java
     */
    public static DvmObject<?> newObject(BaseVM vm, Object value, Class<?> type) {
        return ProxyDvmObject.createObject(vm, value, type);
    }

    private static DvmObject<?> toObject(BaseVM vm, Object value, Class<?> declared) {
        return value == null ? null : ProxyDvmObject.createObject(vm, value, getType(value.getClass(), declared));
    }

    /**
     * @return whether it is what the class of Java makes, and not something of a harness or an object of a class that Java does not have
     */
    private static boolean isJava(DvmObject<?> object) {
        Class<?> type = object.getObjectType() == null ? null : load(object.getObjectType());
        return type != null && type.isInstance(object.getValue());
    }

    /**
     * @return the name that the host has for a cipher. RSA alone is without padding on a phone.
     */
    private static String toHostTransformation(String transformation) {
        String[] parts = transformation.split("/");
        if (parts.length == 1) {
            return "RSA".equalsIgnoreCase(transformation) ? "RSA/ECB/NoPadding" : transformation;
        }
        String mode = "None".equalsIgnoreCase(parts[1]) ? "ECB" : parts[1];
        String padding = "PKCS7Padding".equalsIgnoreCase(parts[2]) ? "PKCS5Padding" : parts[2];
        return parts[0] + "/" + mode + "/" + padding;
    }

    /**
     * The mask of this padding is made with the digest that it is named after on a phone, and with SHA-1 by the host.
     *
     * @return null for another padding
     */
    private static AlgorithmParameterSpec getPadding(Cipher cipher) {
        String algorithm = cipher.getAlgorithm().toUpperCase(Locale.US);
        int index = algorithm.indexOf("OAEPWITH");
        if (index == -1) {
            return null;
        }
        String digest = algorithm.substring(index + "OAEPWITH".length(), algorithm.indexOf("ANDMGF1PADDING"));
        return new OAEPParameterSpec(digest, "MGF1", new MGF1ParameterSpec(digest), PSource.PSpecified.DEFAULT);
    }

    private static UnsupportedOperationException unsupported(DvmMethod method, Throwable cause) {
        return new UnsupportedOperationException(method.getSignature() + ": " + cause, cause);
    }

    /**
     * Of an exception that native code or the VM threw: its value is the message.
     */
    private static DvmObject<?> callThrowable(BaseVM vm, DvmObject<?> object, DvmMethod method) {
        String message = (String) object.getValue();
        switch (method.getMethodName()) {
            case "getMessage":
            case "getLocalizedMessage":
                return ProxyDvmObject.createObject(vm, message);
            case "toString":
                return ProxyDvmObject.createObject(vm, object.getObjectType().getName() + ": " + message);
            case "getCause":
                return null;
            default:
                throw new UnsupportedOperationException(method.getSignature());
        }
    }

    /**
     * @param signature such as <code>java/util/Locale->US:Ljava/util/Locale;</code>
     * @return the object, or the boxed value of a primitive type
     */
    public static Object getStaticField(BaseVM vm, DvmClass dvmClass, String signature) {
        Class<?> type = has(dvmClass) ? load(dvmClass) : null;
        if (type == null) {
            throw new UnsupportedOperationException(signature);
        }
        try {
            Field field = type.getField(signature.substring(signature.indexOf("->") + 2, signature.indexOf(':')));
            Object value = field.get(null);
            return field.getType().isPrimitive() ? value : toObject(vm, value, field.getType());
        } catch (NoSuchFieldException | IllegalAccessException e) {
            throw new UnsupportedOperationException(signature, e);
        }
    }

    /**
     * @return the first element of a collection, or the first key of a map, null when there is none
     */
    private static Object getFirst(Object object) {
        Iterator<?> iterator = object instanceof Collection ? ((Collection<?>) object).iterator() :
                object instanceof Map ? ((Map<?, ?>) object).keySet().iterator() : Collections.emptyIterator();
        return iterator.hasNext() ? iterator.next() : null;
    }

    private static final class Call {

        private final BaseVM vm;
        private final DvmObject<?> object;
        private final DvmMethod method;
        private final Class<?>[] types;
        private final DvmObject<?>[] objects; // among the arguments
        private final Object[] args;
        private final Object[][] elements; // of the arrays of objects among them

        Call(BaseVM vm, DvmObject<?> object, DvmMethod method, VarArg varArg) {
            this.vm = vm;
            this.object = object;
            this.method = method;
            Shorty[] shorties = method.decodeArgsShorty();
            types = new Class[shorties.length];
            objects = new DvmObject[shorties.length];
            args = new Object[shorties.length];
            elements = new Object[shorties.length][];
            for (int i = 0; i < shorties.length; i++) {
                types[i] = shorties[i].decodeType(LOADER);
                if (types[i] == null) { // one that only the phone has
                    throw new UnsupportedOperationException(method.getSignature());
                }
                if (shorties[i].getType() == 'L') {
                    objects[i] = varArg.getObjectArg(i);
                    args[i] = toJava(objects[i], types[i]);
                    elements[i] = objects[i] instanceof ArrayObject ? ((Object[]) args[i]).clone() : null;
                } else {
                    args[i] = ProxyUtils.getPrimitive(varArg, i, shorties[i].getType());
                }
            }
        }

        private UnsupportedOperationException unsupported(DvmObject<?> argument) {
            return new UnsupportedOperationException(method.getSignature() + " with " + argument + ", value=" + argument.getValue());
        }

        /**
         * A collection can hold any object: that of a class that Java does not have is the {@link DvmObject} itself there.
         */
        private Object toJava(DvmObject<?> argument, Class<?> type) {
            Object value = argument == null ? null : argument.getValue();
            if (argument == null || type != Object.class && !(argument instanceof ArrayObject) && type.isInstance(value)) {
                return value;
            }
            if (argument instanceof ArrayObject && type.isArray()) {
                DvmObject<?>[] elements = ((ArrayObject) argument).getValue();
                Object array = Array.newInstance(type.getComponentType(), elements.length);
                for (int i = 0; i < elements.length; i++) {
                    Array.set(array, i, toJava(elements[i], type.getComponentType()));
                }
                return array;
            }
            if (argument instanceof DvmClass && type == Class.class && load((DvmClass) argument) != null) {
                return load((DvmClass) argument);
            }
            if (type != Object.class) {
                throw unsupported(argument);
            }
            if (isJava(argument)) {
                return value;
            }
            if ("equals".equals(method.getMethodName())) { // to nothing that Java has
                return argument;
            }
            if (!method.getDvmClass().getClassName().startsWith("java/util/")) { // it would call methods of the object
                throw unsupported(argument);
            }
            return argument;
        }

        /**
         * @return the types or the arguments, with those that the method would take from the host
         */
        private <T> T[] withDefaults(T[] array, T locale, T charset) {
            if (WITH_LOCALE.contains(method.getSignature())) {
                T[] all = Arrays.copyOf(array, array.length + 1);
                System.arraycopy(array, 0, all, 1, array.length);
                all[0] = locale;
                return all;
            }
            if (WITH_CHARSET.contains(method.getSignature())) {
                T[] all = Arrays.copyOf(array, array.length + 1);
                all[array.length] = charset;
                return all;
            }
            return array;
        }

        /**
         * @return with the third argument
         */
        private static <T> T[] insert(T[] array, T value) {
            T[] all = Arrays.copyOf(array, array.length + 1);
            System.arraycopy(array, 2, all, 3, array.length - 2);
            all[2] = value;
            return all;
        }

        private Object invoke(Class<?> type) throws NoSuchMethodException, IllegalAccessException, InstantiationException {
            Class<?>[] types = withDefaults(this.types, Locale.class, Charset.class);
            Object[] args = withDefaults(this.args, Locale.US, StandardCharsets.UTF_8);
            if (method.isConstructor()) {
                Constructor<?> constructor = type.getConstructor(types);
                try {
                    return toObject(vm, constructor.newInstance(args), type);
                } catch (InvocationTargetException e) {
                    throwException(e.getTargetException());
                    return null;
                }
            }
            Object thisObject = object == null ? null : object.getValue();
            if (object != null) {
                checkObject(type, thisObject);
            } else if (type == Cipher.class) {
                args[0] = toHostTransformation((String) args[0]);
            }
            AlgorithmParameterSpec padding = thisObject instanceof Cipher && "init".equals(method.getMethodName()) ? getPadding((Cipher) thisObject) : null;
            if (padding != null && Arrays.stream(types).noneMatch(c -> c == AlgorithmParameterSpec.class || c == AlgorithmParameters.class)) {
                types = insert(types, AlgorithmParameterSpec.class);
                args = insert(args, padding);
            }
            Method javaMethod = object == null ? type.getMethod(method.getMethodName(), types) : findMethod(type, thisObject, types);
            Class<?> returnType = javaMethod.getReturnType();
            try {
                Object result = javaMethod.invoke(thisObject, args);
                storeElements();
                return returnType.isPrimitive() ? result : toResult(result, thisObject, returnType);
            } catch (InvocationTargetException e) {
                throwException(e.getTargetException());
                return ProxyMethod.getDefaultValue(returnType);
            }
        }

        /**
         * A list from a harness can have the {@link DvmObject} of each string, which is not equal to a string. And what only the
         * class of an object knows, as its text, is not known for one that Java does not have, or that the host has another
         * class for, such as a key.
         */
        private void checkObject(Class<?> type, Object thisObject) {
            Object first = getFirst(thisObject);
            String name = method.getMethodName();
            boolean compares = Arrays.stream(objects).anyMatch(Objects::nonNull);
            boolean describes = "toString".equals(name) || "hashCode".equals(name);
            if (first instanceof DvmObject && (compares && isJava((DvmObject<?>) first) || describes)) {
                throw new UnsupportedOperationException(method.getSignature() + " with elements like " + first);
            }
            if (describes && thisObject != null && isOfHost(thisObject.getClass()) && !thisObject.getClass().getName().startsWith("java.")) {
                throw unsupported(object);
            }
            if (type == Object.class && !isJava(object)) {
                throw unsupported(object);
            }
        }

        /**
         * @return the method in the class, or in one that it inherits it from when the object is of another: an ArrayList of a
         * harness can be any List. Only those that are public can be called.
         */
        private Method findMethod(Class<?> type, Object thisObject, Class<?>[] types) throws NoSuchMethodException {
            Set<Class<?>> classes = getClasses(type);
            if (type.isInstance(thisObject)) {
                classes.add(Object.class);
            }
            for (Class<?> c : classes) {
                if (isPublic(c) && c.isInstance(thisObject)) {
                    try {
                        return c.getMethod(method.getMethodName(), types);
                    } catch (NoSuchMethodException ignored) { // the next one may have it
                    }
                }
            }
            throw new NoSuchMethodException(method.getMethodName() + method.getArgs() + " of " + object + ", value=" + thisObject);
        }

        /**
         * What the method stored to an array of objects, as Collection.toArray does.
         */
        private void storeElements() {
            for (int i = 0; i < args.length; i++) {
                for (int k = 0; elements[i] != null && k < elements[i].length; k++) {
                    Object element = Array.get(args[i], k);
                    if (element != elements[i][k]) {
                        ((ArrayObject) objects[i]).getValue()[k] = toObject(vm, element, types[i].getComponentType());
                    }
                }
            }
        }

        /**
         * StringBuilder.append gives itself.
         */
        private DvmObject<?> toResult(Object result, Object thisObject, Class<?> type) {
            if (result == null) {
                return null;
            }
            if (result == thisObject) {
                return object;
            }
            for (int i = 0; i < args.length; i++) {
                if (objects[i] != null && result == args[i]) {
                    return objects[i];
                }
            }
            return toObject(vm, result, type);
        }

        /**
         * The exception is pending, as that of the method is on a phone. But that the host does not know an algorithm does not
         * tell that a phone does not either.
         */
        private void throwException(Throwable cause) {
            if (cause instanceof Error) {
                throw (Error) cause;
            }
            if ("getInstance".equals(method.getMethodName()) || cause instanceof InvalidAlgorithmParameterException) {
                throw JavaClasses.unsupported(method, cause);
            }
            log.warn("{} on {} threw {}", method.getSignature(), object, cause.toString());
            vm.throwException(toObject(vm, cause, Throwable.class));
        }

    }

}
