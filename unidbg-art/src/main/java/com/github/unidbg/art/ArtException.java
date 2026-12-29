package com.github.unidbg.art;

/**
 * What code of the guest threw and did not catch.
 */
public class ArtException extends RuntimeException {

    private final transient ArtObject throwable;

    /**
     * @param code       what was called
     * @param stackTrace of the guest, which begins with what was thrown
     * @param cause      that code of the host threw, see {@link ArtClass#replace}, or null
     */
    ArtException(String code, String stackTrace, ArtObject throwable, Throwable cause) {
        super(code + " throws " + stackTrace.trim(), cause);
        this.throwable = throwable;
    }

    /**
     * @return the object of the guest
     */
    public ArtObject getThrowable() {
        return throwable;
    }

}
