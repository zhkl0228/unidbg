package com.github.unidbg.ios;

import com.github.unidbg.EmulatorBuilder;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.ipa.IpaLoader;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

public class DarwinEmulatorBuilder extends EmulatorBuilder<ARMEmulator<DarwinFileIO>> {

    public static DarwinEmulatorBuilder for32Bit() {
        return new DarwinEmulatorBuilder(false);
    }

    public static DarwinEmulatorBuilder for64Bit() {
        return new DarwinEmulatorBuilder(true);
    }

    protected DarwinEmulatorBuilder(boolean is64Bit) {
        super(is64Bit);

        IpaLoader.addEnv(envList);
    }

    protected final List<String> envList = new ArrayList<>();

    public DarwinEmulatorBuilder addEnv(String env) {
        envList.add(env);
        return this;
    }

    /**
     * Takes the libraries of the system and their files from the firmware of a device, in place of those of iOS 7.1 that unidbg has.
     *
     * @param directory with the files of iOS 12 for arm64 at their paths, which native/ios/shared_cache/extract_firmware.sh takes
     *                  out of an IPSW. The libraries are all in System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.
     */
    public DarwinEmulatorBuilder setFirmware(File directory) {
        if (!is64Bit) {
            throw new UnsupportedOperationException("The firmware of a 32-bit system");
        }
        envList.add(DarwinARM64Emulator.FIRMWARE_ENV + directory.getAbsolutePath());
        return this;
    }

    @Override
    public ARMEmulator<DarwinFileIO> build() {
        return is64Bit ?
                new DarwinARM64Emulator(processName, rootDir, backendFactories, envList.toArray(new String[0])) :
                new DarwinARMEmulator(processName, rootDir, backendFactories, envList.toArray(new String[0]));
    }

}
