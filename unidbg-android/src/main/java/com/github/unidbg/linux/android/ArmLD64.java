package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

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
    Svc createDlopenSvc(Function function) {
        return new Arm64Svc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                ByteBuffer buffer = ByteBuffer.allocate(56);
                buffer.order(ByteOrder.LITTLE_ENDIAN);
                buffer.putInt(0xd10043ff); // "sub sp, sp, #0x10"
                buffer.putInt(0xa9007bfd); // "stp x29, x30, [sp]"
                buffer.putInt(Arm64Svc.assembleSvc(svcNumber)); // "svc #0x" + Integer.toHexString(svcNumber)
                buffer.putInt(0xf94003ed); // "ldr x13, [sp]"
                buffer.putInt(0x910023ff); // "add sp, sp, #0x8", manipulated stack in dlopen
                buffer.putInt(0xf10001bf); // "cmp x13, #0"
                buffer.putInt(0x54000060); // "b.eq #0x24"
                buffer.putInt(0x10ffff9e); // "adr lr, #-0xf", jump to ldr x13, [sp]
                buffer.putInt(0xd61f01a0); // "br x13", call init array
                buffer.putInt(0xf94003e0); // "ldr x0, [sp]", with return address
                buffer.putInt(0x910023ff); // "add sp, sp, #0x8"
                buffer.putInt(0xa9407bfd); // "ldp x29, x30, [sp]"
                buffer.putInt(0x910043ff); // "add sp, sp, #0x10"
                buffer.putInt(0xd65f03c0); // "ret"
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
        return new Arm64Svc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                // Normal service numbers fit the fixed 29-instruction trampoline.
                // Keep the existing assembler path for reserved or unusual inputs,
                // preserving its acceptance, failures, and resource-close ordering.
                if (svcNumber >= 0 && svcNumber < Arm64Svc.SVC_MAX - 1 &&
                        Svc.POST_CALLBACK_SYSCALL_NUMBER >= 0 &&
                        Svc.POST_CALLBACK_SYSCALL_NUMBER <= 0xffff) {
                    ByteBuffer buffer = ByteBuffer.allocate(116).order(ByteOrder.LITTLE_ENDIAN);
                    buffer.putInt(0xd10043ff); // sub sp, sp, #0x10
                    buffer.putInt(0xa9007bfd); // stp x29, x30, [sp]
                    buffer.putInt(Arm64Svc.assembleSvc(svcNumber)); // svc #svcNumber
                    buffer.putInt(0xf94003ed); // ldr x13, [sp]
                    buffer.putInt(0x910023ff); // add sp, sp, #8
                    buffer.putInt(0xf10001bf); // cmp x13, #0
                    buffer.putInt(0x54000200); // b.eq 0x58
                    buffer.putInt(0xf94003e0); // ldr x0, [sp]
                    buffer.putInt(0x910023ff); // add sp, sp, #8
                    buffer.putInt(0xf94003e1); // ldr x1, [sp]
                    buffer.putInt(0x910023ff); // add sp, sp, #8
                    buffer.putInt(0xf94003e2); // ldr x2, [sp]
                    buffer.putInt(0x910023ff); // add sp, sp, #8
                    buffer.putInt(0xd63f01a0); // blr x13
                    buffer.putInt(0x7100001f); // cmp w0, #0
                    buffer.putInt(0x54fffe80); // b.eq 0x0c
                    buffer.putInt(0xf94003ed); // ldr x13, [sp]
                    buffer.putInt(0x910023ff); // add sp, sp, #8
                    buffer.putInt(0xf10001bf); // cmp x13, #0
                    buffer.putInt(0x54000060); // b.eq 0x58
                    buffer.putInt(0x910063ff); // add sp, sp, #0x18
                    buffer.putInt(0x17fffffb); // b 0x40
                    buffer.putInt(0xd2800008); // mov x8, #0
                    buffer.putInt(0xd280000c | (svcNumber << 5)); // mov x12, #svcNumber
                    buffer.putInt(0xd2800010 | (Svc.POST_CALLBACK_SYSCALL_NUMBER << 5)); // mov x16, #POST_CALLBACK_SYSCALL_NUMBER
                    buffer.putInt(0xd4000001); // svc #0
                    buffer.putInt(0xa9407bfd); // ldp x29, x30, [sp]
                    buffer.putInt(0x910043ff); // add sp, sp, #0x10
                    buffer.putInt(0xd65f03c0); // ret
                    return writeCode(svcMemory, "dl_iterate_phdr", buffer.array());
                }
                try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                    KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                            "sub sp, sp, #0x10",
                            "stp x29, x30, [sp]",
                            "svc #0x" + Integer.toHexString(svcNumber),

                            "ldr x13, [sp]",
                            "add sp, sp, #0x8",
                            "cmp x13, #0",
                            "b.eq #0x58",
                            "ldr x0, [sp]",
                            "add sp, sp, #0x8",
                            "ldr x1, [sp]",
                            "add sp, sp, #0x8",
                            "ldr x2, [sp]",
                            "add sp, sp, #0x8",
                            "blr x13",
                            "cmp w0, #0",
                            "b.eq #0xc",

                            "ldr x13, [sp]",
                            "add sp, sp, #0x8",
                            "cmp x13, #0",
                            "b.eq #0x58",
                            "add sp, sp, #0x18",
                            "b 0x40",

                            "mov x8, #0",
                            "mov x12, #0x" + Integer.toHexString(svcNumber),
                            "mov x16, #0x" + Integer.toHexString(Svc.POST_CALLBACK_SYSCALL_NUMBER),
                            "svc #0",

                            "ldp x29, x30, [sp]",
                            "add sp, sp, #0x10",
                            "ret"));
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
