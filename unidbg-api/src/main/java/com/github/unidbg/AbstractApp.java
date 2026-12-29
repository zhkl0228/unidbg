package com.github.unidbg;

import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.frida.Frida;
import com.github.unidbg.frida.FridaGadget;
import com.github.unidbg.frida.FridaVersion;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;

/**
 * What was opened to be run, with its emulator.
 *
 * @param <T> the files of the platform
 */
public abstract class AbstractApp<T extends NewFileIO, E extends Emulator<T>> implements Closeable {

    protected final E emulator;

    protected AbstractApp(E emulator) {
        this.emulator = emulator;
    }

    public final E getEmulator() {
        return emulator;
    }

    /**
     * Logs the files that the target opens.
     */
    public void setVerbose(boolean verbose) {
        emulator.getSyscallHandler().setVerbose(verbose);
    }

    /**
     * For files that the target opens. Of several resolvers the one added last is asked first.
     */
    public final void addIOResolver(IOResolver<T> resolver) {
        emulator.getSyscallHandler().addIOResolver(resolver);
    }

    private Module module;

    protected final Module setModule(Module module) {
        this.module = module;
        return module;
    }

    /**
     * What was loaded last, whose functions {@link #call} calls.
     */
    public final Module getModule() {
        if (module == null) {
            throw new IllegalStateException("Nothing is loaded yet");
        }
        return module;
    }

    /**
     * Loads the file that was opened, and what it needs.
     */
    public abstract Module load();

    /**
     * Calls a function that the module or a library that it needs exports.
     *
     * @param function as it is in C, or the mangled name of C++ and Swift
     * @param args     see {@link GuestCall}
     */
    public final CallResult call(String function, Object... args) {
        return call(getModule(), function, args);
    }

    public final CallResult call(Module module, String function, Object... args) {
        Symbol symbol = module.findSymbolByName(toSymbolName(function));
        if (symbol == null) {
            throw new IllegalArgumentException(module.name + " and what it needs have no symbol " + function + ": call the function by its offset");
        }
        return GuestCall.call(emulator, function, symbol.getAddress(), args);
    }

    protected abstract String toSymbolName(String function);

    /**
     * Calls a function by its address.
     *
     * @param offset from the first byte of the module, for a Thumb function with one added
     * @param args   see {@link GuestCall}
     */
    public final CallResult call(long offset, Object... args) {
        return call(getModule(), offset, args);
    }

    public final CallResult call(Module module, long offset, Object... args) {
        return GuestCall.call(emulator, module.name + "!0x" + Long.toHexString(offset), module.base + offset, args);
    }

    private Frida<T> frida;

    private Frida<T> getFrida() {
        if (frida == null) {
            frida = new Frida<>(emulator, getFridaGadget());
        }
        return frida;
    }

    /**
     * Without it, it is the latest one.
     */
    public final void setFridaVersion(FridaVersion version) {
        getFrida().setVersion(version);
    }

    /**
     * @param version any, such as 17.32.3
     */
    public final void setFridaVersion(String version) {
        getFrida().setVersion(version);
    }

    /**
     * Takes a gadget that was downloaded or built already.
     */
    public final void setFridaGadget(File gadget) {
        getFrida().setGadget(gadget);
    }

    /**
     * Runs a script of <a href="https://frida.re">Frida</a>, whose gadget is downloaded when it is needed first. What is loaded
     * later can be hooked before its initializers run, with <code>Process.attachModuleObserver</code>.
     *
     * @param script JavaScript, or what frida-compile has made of several files or of TypeScript
     */
    public final void loadFrida(File script) {
        String setup = prepareFrida();
        getFrida().loadScript(script, setup);
    }

    /**
     * Has the tools of Frida connect to a port of this host, and returns once one has: with
     * <code>frida -H 127.0.0.1:27042 -f re.frida.Gadget -l hook.js</code> after the script has run, so that it can hook what is
     * loaded next, and with <code>frida -H 127.0.0.1:27042 Gadget</code> at once.
     *
     * @param port 27042 is that which the tools expect
     */
    public final void listenFrida(int port) {
        prepareFrida();
        getFrida().listen(port);
    }

    /**
     * Has the process answer the tools of {@link #listenFrida} until they disconnect. The guest only runs during a call of Java, so
     * they get no answer otherwise.
     */
    public final void serveFrida() {
        getFrida().serve();
    }

    protected abstract FridaGadget getFridaGadget();

    /**
     * Called before Frida is loaded, which only sees a runtime that has started.
     *
     * @return JavaScript that runs before a script, on its first line
     */
    protected String prepareFrida() {
        return "";
    }

    /**
     * Runs the main function of what was opened.
     *
     * @param args those behind the name of the program
     * @return its exit status
     * @throws IllegalStateException when it failed, with the reason as its cause
     */
    public final int run(String... args) {
        int status = runMain(args);
        RuntimeException failure = emulator.getFailure();
        if (status == -1 && failure != null) {
            throw new IllegalStateException("The program failed: " + failure, failure);
        }
        return status;
    }

    protected abstract int runMain(String... args);

    @Override
    public final void close() {
        try {
            emulator.close();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

}
