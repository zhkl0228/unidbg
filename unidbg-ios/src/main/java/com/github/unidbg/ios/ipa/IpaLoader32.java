package com.github.unidbg.ios.ipa;

import java.io.File;

@SuppressWarnings("unused")
public class IpaLoader32 extends IpaLoader {

    public IpaLoader32(File ipa, File rootDir) {
        super(ipa, rootDir, false);
    }

}
