package com.github.unidbg.ios.patch;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;

/**
 * The functions of the Objective-C runtime that code for iOS 16 and later calls, which that of iOS 15.4 does not have yet:
 * objc_retain_x19 and the like, which take the object in a register, and objc_claimAutoreleasedReturnValue.
 */
public class LibObjcFunctions implements HookListener {

    private static final String RETAIN = "_objc_retain_x";
    private static final String RELEASE = "_objc_release_x";

    private final Emulator<?> emulator;
    private final Map<String, Long> functions = new HashMap<>();

    public LibObjcFunctions(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    @Override
    public long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
        if (symbolName.startsWith(RETAIN)) {
            return jumpTo("_objc_retain", symbolName, Integer.parseInt(symbolName.substring(RETAIN.length())));
        }
        if (symbolName.startsWith(RELEASE)) {
            return jumpTo("_objc_release", symbolName, Integer.parseInt(symbolName.substring(RELEASE.length())));
        }
        if ("_objc_claimAutoreleasedReturnValue".equals(symbolName)) {
            return jumpTo("_objc_retainAutoreleasedReturnValue", symbolName, 0);
        }
        return 0;
    }

    /**
     * Code that calls a function of the runtime with the object in the given register.
     */
    private long jumpTo(String functionName, String symbolName, int register) {
        return functions.computeIfAbsent(symbolName, name -> {
            Module runtime = emulator.getMemory().findModule("libobjc.A.dylib");
            Symbol function = runtime.findSymbolByName(functionName, false);
            byte[] code = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(0xaa0003e0 | register << 16) // mov x0, x<register>
                    .putInt(0x58000070) // ldr x16, #0xc
                    .putInt(0xd61f0200) // br x16
                    .putInt(0xd503201f) // nop
                    .putLong(function.getAddress()).array();
            UnidbgPointer pointer = emulator.getSvcMemory().allocate(code.length, name);
            pointer.write(code);
            return pointer.peer;
        });
    }

}
