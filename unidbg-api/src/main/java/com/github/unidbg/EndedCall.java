package com.github.unidbg;

/**
 * What the call of a function gives that did not return: something failed in it, or the guest ended its process. As a number it is
 * -1 or the exit status.
 */
public final class EndedCall extends Number {

    private final int value;
    private final RuntimeException cause; // null for an exit

    private EndedCall(int value, RuntimeException cause) {
        this.value = value;
        this.cause = cause;
    }

    public static EndedCall failed(RuntimeException cause) {
        return new EndedCall(-1, cause);
    }

    public static EndedCall exited(int status) {
        return new EndedCall(status, null);
    }

    /**
     * @return what has failed, null when the guest has called exit
     */
    public RuntimeException getCause() {
        return cause;
    }

    /**
     * @param function what was called
     */
    IllegalStateException toException(String function) {
        return cause == null ? new IllegalStateException(function + " ended the process with status " + value) :
                new IllegalStateException(function + " failed: " + cause, cause);
    }

    @Override
    public int intValue() {
        return value;
    }

    @Override
    public long longValue() {
        return value;
    }

    @Override
    public float floatValue() {
        return value;
    }

    @Override
    public double doubleValue() {
        return value;
    }

    @Override
    public String toString() {
        return Integer.toString(value);
    }

}
