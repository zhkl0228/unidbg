package com.github.unidbg.ios.patch;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.ModulePatcher;
import com.sun.jna.Pointer;

import java.nio.charset.StandardCharsets;

/**
 * Has the variables behind _NSGetArgc() and the like tell what the program is started with.
 */
public class LibDyldPatcher extends ModulePatcher {

    private final Pointer vars;
    private final int argc;
    private final Pointer argv;
    private final Pointer environ;

    /**
     * @param vars the struct ProgramVars, which gets the addresses of the variables
     */
    public LibDyldPatcher(Pointer vars, int argc, Pointer argv, Pointer environ) {
        super("/usr/lib/system/libdyld.dylib");
        this.vars = vars;
        this.argc = argc;
        this.argv = argv;
        this.environ = environ;
    }

    @Override
    protected void patch32(Emulator<?> emulator, Module module) {
        patch(emulator, module);
    }

    @Override
    protected void patch64(Emulator<?> emulator, Module module) {
        patch(emulator, module);
    }

    private void patch(Emulator<?> emulator, Module module) {
        findVariable(emulator, module, "_NXArgc", 1).setInt(0, argc);
        findVariable(emulator, module, "_NXArgv", 2).setPointer(0, argv);
        findVariable(emulator, module, "_environ", 3).setPointer(0, environ);
        Pointer path = argv.getPointer(0);
        String name = path.getString(0);
        String directory = name.substring(0, name.lastIndexOf('/') + 1);
        findVariable(emulator, module, "___progname", 4).setPointer(0, path.share(directory.getBytes(StandardCharsets.UTF_8).length));
    }

    private Pointer findVariable(Emulator<?> emulator, Module module, String name, int index) {
        Pointer variable = UnidbgPointer.pointer(emulator, module.findSymbolByName(name, false).getAddress());
        vars.setPointer((long) index * emulator.getPointerSize(), variable);
        return variable;
    }
}
