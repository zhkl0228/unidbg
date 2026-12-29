package com.github.unidbg.art;

/**
 * An object of the guest, which its garbage collector keeps as long as this is in use.
 */
public class ArtObject {

    final ArtRuntime runtime;
    final long reference;
    private final ArtClass type;

    /**
     * @param reference a global one
     * @param type      null for a class
     */
    ArtObject(ArtRuntime runtime, long reference, ArtClass type) {
        this.runtime = runtime;
        this.reference = reference;
        this.type = type;
    }

    /**
     * @return the class that the object has, which can be another one than that a method declares for its result
     */
    public ArtClass getType() {
        return type;
    }

    /**
     * Calls a method of the object, a private one as well.
     *
     * @param method such as <code>sign([BLjava/lang/String;)[B</code>
     * @param args   values as Java has them, or any {@link ArtObject}. An array of a primitive type has afterwards what the method
     *               stored to it.
     * @return the boxed value of a primitive type; a <code>String</code>, a number or an array as in Java; any other object as an
     * {@link ArtObject}
     * @throws ArtException          with what the method threw
     * @throws IllegalStateException when the method does not return, with the reason as its cause
     */
    @SuppressWarnings("unchecked")
    public final <V> V call(String method, Object... args) {
        return (V) runtime.callMethod(this, getType(), false, method, args == null ? new Object[1] : args);
    }

    /**
     * @param field its name and type, such as <code>count:I</code>
     * @return as from {@link #call}
     */
    @SuppressWarnings("unchecked")
    public final <V> V getField(String field) {
        return (V) runtime.getField(this, getType(), false, field);
    }

    /**
     * @param field see {@link #getField}
     */
    public final void setField(String field, Object value) {
        runtime.setField(this, getType(), false, field, value);
    }

    /**
     * Runs nothing in the guest: call its <code>toString()Ljava/lang/String;</code> for the text of the object.
     */
    @Override
    public String toString() {
        return type.getName() + "@0x" + Long.toHexString(reference);
    }

}
