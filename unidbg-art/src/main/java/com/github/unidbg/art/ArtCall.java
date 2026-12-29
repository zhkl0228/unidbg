package com.github.unidbg.art;

import java.util.function.Function;

/**
 * The call of a method that code of the host runs, see {@link ArtClass#replace}, {@link ArtClass#implement} and {@link ArtApp#answer}.
 */
public final class ArtCall {

    private final ArtClass declaringClass;
    private final String method;
    private final ArtObject target;
    private final Object[] args;
    private final Function<Object[], Object> original;

    /**
     * @param original runs the code that the method had, null when it had none
     */
    ArtCall(ArtClass declaringClass, String method, ArtObject target, Object[] args, Function<Object[], Object> original) {
        this.declaringClass = declaringClass;
        this.method = method;
        this.target = target;
        this.args = args;
        this.original = original;
    }

    /**
     * @return the class or the interface that has the method
     */
    public ArtClass getDeclaringClass() {
        return declaringClass;
    }

    /**
     * @return such as <code>sign([B)[B</code>
     */
    public String getMethod() {
        return method;
    }

    /**
     * @return the object whose method is called, the class for a static one
     */
    public ArtObject getTarget() {
        return target;
    }

    /**
     * @return the arguments as {@link ArtObject#call} returns values. What is stored to one that is an array of a primitive type, the
     * caller has afterwards.
     */
    public Object[] getArgs() {
        return args;
    }

    @SuppressWarnings("unchecked")
    public <V> V getArg(int index) {
        return (V) args[index];
    }

    /**
     * Runs the code that a replaced method had before, for the same object.
     *
     * @param args see {@link ArtObject#call}, {@link #getArgs()} for those of this call
     */
    @SuppressWarnings("unchecked")
    public <V> V callOriginal(Object... args) {
        if (original == null) {
            throw new UnsupportedOperationException(declaringClass.getName() + "->" + method + " has no code in the guest");
        }
        return (V) original.apply(args == null ? new Object[1] : args);
    }

}
