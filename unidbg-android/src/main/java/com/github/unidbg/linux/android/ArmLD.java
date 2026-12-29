package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class ArmLD extends AndroidLD {

    ArmLD(SvcMemory svcMemory) {
        super(svcMemory);
    }

    @Override
    Svc createSvc(Function function) {
        return new ArmSvc() {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.call(emulator);
            }
        };
    }

    @Override
    Svc createEmptyFunction(String name) {
        return new ArmSvc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                return writeCode(svcMemory, name, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(0xe12fff1e /* bx lr */).array());
            }
            @Override
            public long handle(Emulator<?> emulator) {
                throw new UnsupportedOperationException(name);
            }
        };
    }

    @Override
    Svc createCallingSvc(String name, CallingFunction function, boolean untilResult) {
        return new ArmSvc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                ByteBuffer buffer = ByteBuffer.allocate(48).order(ByteOrder.LITTLE_ENDIAN);
                buffer.putInt(0xe92d4010); // push {r4, lr}
                buffer.putInt(0xe1a0400d); // mov r4, sp
                buffer.putInt(ArmSvc.assembleSvc(svcNumber)); // svc #svcNumber
                buffer.putInt(0xe8bd000f); // next: pop {r0-r3}
                buffer.putInt(0xe3530000); // cmp r3, #0
                buffer.putInt(0x0a000003); // beq end
                buffer.putInt(0xe12fff33); // blx r3
                buffer.putInt(0xe3500000); // cmp r0, #0
                buffer.putInt(untilResult ? 0x1a000000 : 0xe320f000); // bne end or nop
                buffer.putInt(0xeafffff8); // b next
                buffer.putInt(0xe1a0d004); // end: mov sp, r4
                buffer.putInt(0xe8bd8010); // pop {r4, pc}
                return writeCode(svcMemory, name, buffer.array());
            }
            @Override
            public long handle(Emulator<?> emulator) {
                return call(emulator, function);
            }
        };
    }

}
