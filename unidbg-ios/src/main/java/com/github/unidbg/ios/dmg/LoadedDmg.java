package com.github.unidbg.ios.dmg;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.ipa.LoadedApp;

public class LoadedDmg extends LoadedApp {

    LoadedDmg(Emulator<DarwinFileIO> emulator, Module executable, String bundleIdentifier, String bundleVersion) {
        super(emulator, executable, bundleIdentifier, bundleVersion);
    }

}
