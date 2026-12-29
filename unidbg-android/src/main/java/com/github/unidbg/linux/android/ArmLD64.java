package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class ArmLD64 extends AndroidLD {

    ArmLD64(SvcMemory svcMemory) {
        super(svcMemory);
    }

    @Override
    Svc createSvc(Function function) {
        return new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.call(emulator);
            }
        };
    }

    @Override
    Svc createEmptyFunction(String name) {
        return new Arm64Svc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                return writeCode(svcMemory, name, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(0xd65f03c0 /* ret */).array());
            }
            @Override
            public long handle(Emulator<?> emulator) {
                throw new UnsupportedOperationException(name);
            }
        };
    }

    @Override
    Svc createCallingSvc(String name, CallingFunction function, boolean untilResult) {
        return new Arm64Svc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                ByteBuffer buffer = ByteBuffer.allocate(52).order(ByteOrder.LITTLE_ENDIAN);
                buffer.putInt(0xa9bf7bfd); // stp x29, x30, [sp, #-16]!
                buffer.putInt(0x910003fd); // mov x29, sp
                buffer.putInt(Arm64Svc.assembleSvc(svcNumber)); // svc #svcNumber
                buffer.putInt(0xa94007e0); // next: ldp x0, x1, [sp]
                buffer.putInt(0xa94137e2); // ldp x2, x13, [sp, #16]
                buffer.putInt(0x910083ff); // add sp, sp, #32
                buffer.putInt(0xb400008d); // cbz x13, end
                buffer.putInt(0xd63f01a0); // blr x13
                buffer.putInt(untilResult ? 0x35000040 : 0xd503201f); // cbnz w0, end or nop
                buffer.putInt(0x17fffffa); // b next
                buffer.putInt(0x910003bf); // end: mov sp, x29
                buffer.putInt(0xa8c17bfd); // ldp x29, x30, [sp], #16
                buffer.putInt(0xd65f03c0); // ret
                return writeCode(svcMemory, name, buffer.array());
            }
            @Override
            public long handle(Emulator<?> emulator) {
                return call(emulator, function);
            }
        };
    }

}
