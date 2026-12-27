package com.github.unidbg.ios.ipa;

import com.alibaba.fastjson.JSON;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.MachOLoader;

import java.util.Objects;
import java.util.stream.Stream;

/**
 * An app whose executable is loaded, and what its UIDevice tells.
 */
public abstract class LoadedApp {

    private final Emulator<DarwinFileIO> emulator;
    private final Module executable;
    private final String bundleIdentifier;
    private final String bundleVersion;
    private final ArgsRequest args = new ArgsRequest();

    protected LoadedApp(Emulator<DarwinFileIO> emulator, Module executable, String bundleIdentifier, String bundleVersion) {
        this.emulator = emulator;
        this.executable = executable;
        this.bundleIdentifier = bundleIdentifier;
        this.bundleVersion = bundleVersion;
    }

    public String getBundleIdentifier() {
        return bundleIdentifier;
    }

    public String getBundleVersion() {
        return bundleVersion;
    }

    public Module getExecutable() {
        return executable;
    }

    public Emulator<DarwinFileIO> getEmulator() {
        return emulator;
    }

    /**
     * Calls the main function of the app. Its delegate gets the messages of a launch when the app has the libraries of a firmware, and
     * the result is 0 as soon as it has been launched, as the main function does not return then. The timers and the main queue of the
     * app go on with {@link com.github.unidbg.thread.ThreadDispatcher#runThreads(long, java.util.concurrent.TimeUnit)}.
     *
     * @return its result
     */
    public int callEntry() {
        if (!((MachOLoader) emulator.getMemory()).isUsingFirmware()) {
            return executable.callEntry(emulator, "-args", JSON.toJSONString(args));
        }
        if (Stream.of(args.getSystemName(), args.getModel(), args.getName(), args.getIdentifierForVendor(), args.getAdvertisingIdentifier(), args.getCarrierName()).anyMatch(Objects::nonNull)) {
            throw new IllegalStateException("The UIDevice of a firmware asks the services of the system: set the values of DarwinSyscallHandler");
        }
        return executable.callEntry(emulator);
    }

    /**
     * With the libraries of a firmware the delegate always gets the message.
     */
    public void setCallFinishLaunchingWithOptions(boolean callFinishLaunchingWithOptions) {
        args.setCallFinishLaunchingWithOptions(callFinishLaunchingWithOptions);
    }

    /**
     * The initializers of the app have run already: set it in {@link EmulatorConfigurator#configure} if they ask for it.
     * @see MachOLoader#setSystemVersion(String)
     */
    public void setSystemVersion(String systemVersion) {
        ((MachOLoader) emulator.getMemory()).setSystemVersion(systemVersion);
    }

    public void setSystemName(String systemName) {
        args.setSystemName(systemName);
    }

    public void setModel(String model) {
        args.setModel(model);
    }

    public void setName(String name) {
        args.setName(name);
    }

    public void setIdentifierForVendor(String identifierForVendor) {
        args.setIdentifierForVendor(identifierForVendor);
    }

    public void setAdvertisingIdentifier(String advertisingIdentifier) {
        args.setAdvertisingIdentifier(advertisingIdentifier);
    }

    public void setCarrierName(String carrierName) {
        args.setCarrierName(carrierName);
    }

}
