package com.github.unidbg.ios.objc;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.PointerArg;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

/**
 * A block that Java implements, for a method that takes one, like a completion handler. It is a global one, as the
 * compiler makes of a block that captures nothing: copying and releasing it does nothing, and it stays until the
 * emulator is closed.
 */
public class NSBlock implements PointerArg {

    public interface Function {
        /**
         * @param block the arguments: 0 is the block itself, those it is called with start at 1.
         * @return what the block returns, 0 when that is void.
         */
        long invoke(Emulator<?> emulator, RegisterContext block);
    }

    private static final int BLOCK_IS_GLOBAL = 1 << 28;

    private static final int BLOCK_SIZE = 0x20; // struct Block_layout: isa, flags, reserved, invoke, descriptor
    private static final int DESCRIPTOR_SIZE = 0x10; // struct Block_descriptor: reserved, size

    private final UnidbgPointer block;

    NSBlock(Emulator<?> emulator, Function function) {
        if (emulator.is32Bit()) {
            throw new UnsupportedOperationException("NSBlock of 32-bit code");
        }
        Module module = emulator.getMemory().findModule("libsystem_blocks.dylib");
        Symbol isa = module.findSymbolByName("__NSConcreteGlobalBlock", false);

        SvcMemory svcMemory = emulator.getSvcMemory();
        UnidbgPointer invoke = svcMemory.registerSvc(new Arm64Svc("NSBlock") {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.invoke(emulator, emulator.getContext());
            }
        });
        block = emulator.getMemory().malloc(BLOCK_SIZE + DESCRIPTOR_SIZE, true).getPointer();
        Pointer descriptor = block.share(BLOCK_SIZE);
        block.setLong(0, isa.getAddress());
        block.setInt(8, BLOCK_IS_GLOBAL);
        block.setInt(0xc, 0);
        block.setPointer(0x10, invoke);
        block.setPointer(0x18, descriptor);
        descriptor.setLong(0, 0);
        descriptor.setLong(8, BLOCK_SIZE);
    }

    @Override
    public Pointer getPointer() {
        return block;
    }

}
