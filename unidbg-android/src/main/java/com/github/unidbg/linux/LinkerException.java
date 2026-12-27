package com.github.unidbg.linux;

import java.io.IOException;

/**
 * Why the linker does not load a library, in the words that dlerror has for it.
 */
public final class LinkerException extends IOException {

    LinkerException(String message) {
        super(message);
    }

}
