package com.github.unidbg.art;

/**
 * The call of a method that code of the host runs, see {@link ArtClass#replace}.
 */
public final class ArtCall {

    private final ReplacedMethod method;
    private final ArtObject target;
    private final Object[] args;

    ArtCall(ReplacedMethod method, ArtObject target, Object[] args) {
        this.method = method;
        this.target = target;
        this.args = args;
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
     * Runs the code that the method had before, for the same object.
     *
     * @param args see {@link ArtObject#call}, {@link #getArgs()} for those of this call
     */
    @SuppressWarnings("unchecked")
    public <V> V callOriginal(Object... args) {
        return (V) method.callOriginal(target, args == null ? new Object[1] : args);
    }

}
