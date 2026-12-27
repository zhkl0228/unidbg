package com.github.unidbg.linux.android.dvm;

/**
 * What native code threw, or a method of Java that it called, and did not catch until it returned.
 */
public class JniException extends RuntimeException {

    private final transient DvmObject<?> throwable;

    JniException(String method, String className, DvmObject<?> throwable) {
        super(method + " throws " + className + (throwable.getValue() == null ? "" : ": " + throwable.getValue()),
                throwable.getValue() instanceof Throwable ? (Throwable) throwable.getValue() : null);
        this.throwable = throwable;
    }

    /**
     * Its value is the message when native code threw it, and the exception of Java when a method did.
     */
    public DvmObject<?> getThrowable() {
        return throwable;
    }

}
