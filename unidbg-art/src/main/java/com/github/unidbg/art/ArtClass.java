package com.github.unidbg.art;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * A class of the guest, whose methods can be called as well: they are those of <code>java.lang.Class</code>.
 */
public final class ArtClass extends ArtObject {

    private final String name;
    private final Map<String, Long> ids = new HashMap<>();

    /**
     * @param reference a global one
     */
    ArtClass(ArtRuntime runtime, long reference, String name) {
        super(runtime, reference, null);
        this.name = name;
    }

    /**
     * @return such as <code>com.example.Sign</code>
     */
    public String getName() {
        return name;
    }

    @Override
    public ArtClass getType() {
        return runtime.findClass("java/lang/Class");
    }

    /**
     * @param member a method or a field with its type, by which the guest has its number for good
     */
    long getId(boolean isStatic, String member, Function<String, Long> find) {
        return ids.computeIfAbsent(isStatic + member, _member -> find.apply(member));
    }

    /**
     * Calls a static method, see {@link #call}.
     */
    @SuppressWarnings("unchecked")
    public <V> V callStatic(String method, Object... args) {
        return (V) runtime.callMethod(this, this, true, method, args == null ? new Object[1] : args);
    }

    /**
     * @param constructor the types of its parameters, such as <code>(Ljava/lang/String;I)V</code>
     * @param args        see {@link #call}
     */
    public ArtObject newObject(String constructor, Object... args) {
        return runtime.newObject(this, constructor, args == null ? new Object[1] : args);
    }

    /**
     * @param field its name and type, such as <code>MODEL:Ljava/lang/String;</code>
     */
    @SuppressWarnings("unchecked")
    public <V> V getStaticField(String field) {
        return (V) runtime.getField(this, this, true, field);
    }

    /**
     * Also of a final field, which code that is compiled already can have the former value of.
     */
    public void setStaticField(String field, Object value) {
        runtime.setField(this, this, true, field, value);
    }

    /**
     * Lets code of the host run instead of a method, a native one as well:
     * <pre>
     * app.findClass("android/os/Build").replace("getSerial()Ljava/lang/String;", call -&gt; "unknown");
     * app.findClass("com/example/Sign").replace("sign([B)[B", call -&gt; {
     *     byte[] sign = call.callOriginal(call.getArgs());
     *     System.out.println(Arrays.toString(sign));
     *     return sign;
     * });
     * </pre>
     * What the code throws, the guest gets: the object of an {@link ArtException}, or else a <code>java.lang.RuntimeException</code>,
     * and the cause of the {@link ArtException} that a call of the host then ends with is what the code has thrown.
     * This initializes the class. The library with the function of a native method has to be loaded before, as that registers it anew.
     * The backend has to run code of the guest during a callback, which that of KVM does not.
     *
     * @param method such as <code>sign([B)[B</code>, also of a superclass, which has it replaced then. Not one that runs just now
     * @param code   returns a value as for an argument of {@link #call}, null for a method without a result
     */
    public void replace(String method, Function<ArtCall, Object> code) {
        runtime.replaceMethod(this, method, code);
    }

    @Override
    public String toString() {
        return "class " + name;
    }

}
