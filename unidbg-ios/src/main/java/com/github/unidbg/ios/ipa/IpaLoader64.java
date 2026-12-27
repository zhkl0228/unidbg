package com.github.unidbg.ios.ipa;

import java.io.File;

public class IpaLoader64 extends IpaLoader {

    @SuppressWarnings("unused")
    public IpaLoader64(Class<?> callingClass, File rootDir) {
        super(callingClass, rootDir, true);
    }

    /**
     * @param rootDir null for <code>~/.unidbg/rootfs/BUNDLE_IDENTIFIER</code>
     */
    public IpaLoader64(File ipa, File rootDir) {
        super(ipa, rootDir, true);
    }

}
