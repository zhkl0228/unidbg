package com.github.unidbg.ios.ipa;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;

public class LoadedIpa extends LoadedApp {

    LoadedIpa(Emulator<DarwinFileIO> emulator, Module executable, String bundleIdentifier, String bundleVersion) {
        super(emulator, executable, bundleIdentifier, bundleVersion);
    }

}
