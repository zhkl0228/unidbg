package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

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
    Svc createDlopenSvc(Function function) {
        return new ArmSvc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                ByteBuffer buffer = ByteBuffer.allocate(28);
                buffer.order(ByteOrder.LITTLE_ENDIAN);
                buffer.putInt(0xe92d40f0); // push {r4-r7, lr}
                buffer.putInt(ArmSvc.assembleSvc(svcNumber)); // svc #svcNumber
                buffer.putInt(0xe49d7004); // pop {r7}
                buffer.putInt(0xe3570000); // cmp r7, #0
                buffer.putInt(0x124fe010); // subne lr, pc, #16
                buffer.putInt(0x112fff17); // bxne r7
                buffer.putInt(0xe8bd80f1); // pop {r0, r4-r7, pc} with return address
                return writeCode(svcMemory, "dlopen", buffer.array());
            }
            @Override
            public long handle(Emulator<?> emulator) {
                return function.call(emulator);
            }
        };
    }

    @Override
    Svc createIterateSvc(PhdrIterator iterator) {
        return new ArmSvc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm, KeystoneMode.Arm)) {
                    KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                            "push {r4-r7, lr}",
                            "svc #0x" + Integer.toHexString(svcNumber),
                            "pop {r7}",
                            "cmp r7, #0",
                            "beq 0x34",
                            "pop {r0-r2}",
                            "blx r7",
                            "cmp r0, #0",
                            "beq 0x8",
                            "pop {r7}",
                            "cmp r7, #0",
                            "popne {r4-r6}",
                            "bne 0x24",
                            "mov r7, #0",
                            "mov r5, #0x" + Integer.toHexString(Svc.POST_CALLBACK_SYSCALL_NUMBER),
                            "mov r4, #0x" + Integer.toHexString(svcNumber),
                            "svc #0",
                            "pop {r4-r7, pc}"));
                    return writeCode(svcMemory, "dl_iterate_phdr", encoded.getMachineCode());
                }
            }
            @Override
            public long handle(Emulator<?> emulator) {
                return iterator.start(emulator);
            }
            @Override
            public void handlePostCallback(Emulator<?> emulator) {
                iterator.finish();
            }
        };
    }

}
