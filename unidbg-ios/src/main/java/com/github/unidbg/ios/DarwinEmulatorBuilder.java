package com.github.unidbg.ios;

import com.github.unidbg.EmulatorBuilder;
import com.github.unidbg.UnidbgHome;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.firmware.Firmware;
import com.github.unidbg.ios.ipa.IpaLoader;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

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
     * The first time that it is needed this downloads it from Apple, and shows on the console how far that is. The files are
     * kept in <code>~/.unidbg/firmware</code>, see {@link UnidbgHome}.
     */
    public DarwinEmulatorBuilder setFirmware(Firmware firmware) {
        return setFirmware(firmware::getFiles);
    }

    /**
     * Like {@link #setFirmware(Firmware)} without a download.
     *
     * @param file an IPSW of one of the systems that {@link Firmware} knows, or before iOS 10 the ZIP file of the update to it, which
     *             is unpacked once, or a directory with its files
     */
    public DarwinEmulatorBuilder setFirmware(File file) {
        return setFirmware(() -> Firmware.getFiles(file));
    }

    private DarwinEmulatorBuilder setFirmware(Supplier<File> files) {
        if (!is64Bit) {
            throw new UnsupportedOperationException("The firmware of a 32-bit system");
        }
        return addEnv(DarwinARM64Emulator.FIRMWARE_ENV + files.get());
    }

    @Override
    public ARMEmulator<DarwinFileIO> build() {
        return is64Bit ?
                new DarwinARM64Emulator(processName, rootDir, backendFactories, envList.toArray(new String[0])) :
                new DarwinARMEmulator(processName, rootDir, backendFactories, envList.toArray(new String[0]));
    }

}
