package com.github.unidbg.ios;

public interface Loader {

    boolean isPayloadModule(String path);

    /**
     * An app gets no arguments of its own: those of its main function are for the UIApplicationMain of unidbg.
     */
    default boolean isApp() {
        return true;
    }

}
