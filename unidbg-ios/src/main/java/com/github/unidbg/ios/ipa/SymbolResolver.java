package com.github.unidbg.ios.ipa;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmHook;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.context.EditableArm32RegisterContext;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;

public class SymbolResolver implements HookListener {

    private static final Logger log = LoggerFactory.getLogger(SymbolResolver.class);

    private final Emulator<DarwinFileIO> emulator;
    private UnidbgPointer _os_unfair_lock_lock, _os_unfair_lock_unlock;
    private UnidbgPointer _objc_readClassPair;
    private UnidbgPointer _objc_unsafeClaimAutoreleasedReturnValue;

    private UnidbgPointer _dispatch_get_global_queue;
    private UnidbgPointer _dispatch_group_async;

    public SymbolResolver(Emulator<DarwinFileIO> emulator) {
        this.emulator = emulator;
    }

    private long old_dispatch_sync;

    @Override
    public long hook(final SvcMemory svcMemory, String libraryName, String symbolName, final long old) {
        if ("_dispatch_sync".equals(symbolName) && "libdispatch.dylib".equals(libraryName)) {
            old_dispatch_sync = old;
        }
        if ("_dispatch_group_async".equals(symbolName)) {
            if (_dispatch_group_async == null) {
                if (old_dispatch_sync == 0L) {
                    Module dispatch = emulator.getMemory().findModule("libdispatch.dylib");
                    Symbol symbol = dispatch.findSymbolByName("_dispatch_sync", false);
                    old_dispatch_sync = symbol.getAddress();
                }
                if (emulator.is64Bit()) {
                    _dispatch_group_async = svcMemory.registerSvc(new Arm64Hook() {
                        @Override
                        protected HookStatus hook(Emulator<?> emulator) {
                            EditableArm64RegisterContext context = emulator.getContext();
                            Pointer group = context.getPointerArg(0);
                            UnidbgPointer queue = context.getPointerArg(1);
                            UnidbgPointer block = context.getPointerArg(2);
                            log.info("Patch64 dispatch_group_async to dispatch_sync group={}, queue={}, block={}, LR={}", group, queue, block, context.getLRPointer());
                            context.setXLong(0, queue == null ? 0 : queue.peer);
                            context.setXLong(1, block == null ? 0 : block.peer);
                            return HookStatus.RET(emulator, old_dispatch_sync);
                        }
                    });
                } else {
                    _dispatch_group_async = svcMemory.registerSvc(new ArmHook() {
                        @Override
                        protected HookStatus hook(Emulator<?> emulator) {
                            EditableArm32RegisterContext context = emulator.getContext();
                            Pointer group = context.getPointerArg(0);
                            UnidbgPointer queue = context.getPointerArg(1);
                            UnidbgPointer block = context.getPointerArg(2);
                            log.info("Patch32 dispatch_group_async to dispatch_sync group={}, queue={}, block={}, LR={}", group, queue, block, context.getLRPointer());
                            context.setR0(queue == null ? 0 : queue.toIntPeer());
                            context.setR1(block == null ? 0 : block.toIntPeer());
                            return HookStatus.RET(emulator, old_dispatch_sync);
                        }
                    });
                }
            }
            return _dispatch_group_async.peer;
        }
        if ("_dispatch_get_global_queue".equals(symbolName)) {
            if (_dispatch_get_global_queue == null) {
                if (emulator.is64Bit()) {
                    _dispatch_get_global_queue = svcMemory.registerSvc(new Arm64Hook() {
                        @Override
                        protected HookStatus hook(Emulator<?> emulator) {
                            EditableArm64RegisterContext context = emulator.getContext();
                            int identifier = context.getIntArg(0);
                            int flags = context.getIntArg(1);
                            if (log.isDebugEnabled()) {
                                log.debug("dispatch_get_global_queue64 identifier=0x{}, flags=0x{}", Integer.toHexString(identifier), Integer.toHexString(flags));
                            }
                            int QOS_CLASS_USER_INTERACTIVE = 0x21;
                            int QOS_CLASS_USER_INITIATED = 0x19;
                            int QOS_CLASS_DEFAULT = 0x15;
                            int QOS_CLASS_UTILITY = 0x11;
                            int QOS_CLASS_BACKGROUND = 0x9;
                            int DISPATCH_QUEUE_PRIORITY_DEFAULT = 0x0;
                            if (identifier == QOS_CLASS_BACKGROUND ||
                                    identifier == QOS_CLASS_DEFAULT ||
                                    identifier == QOS_CLASS_USER_INITIATED ||
                                    identifier == QOS_CLASS_UTILITY ||
                                    identifier == QOS_CLASS_USER_INTERACTIVE) {
                                context.setXLong(0, DISPATCH_QUEUE_PRIORITY_DEFAULT);
                            }
                            return HookStatus.RET(emulator, old);
                        }
                    });
                } else {
                    _dispatch_get_global_queue = svcMemory.registerSvc(new ArmHook() {
                        @Override
                        protected HookStatus hook(Emulator<?> emulator) {
                            EditableArm32RegisterContext context = emulator.getContext();
                            int identifier = context.getIntArg(0);
                            int flags = context.getIntArg(1);
                            if (log.isDebugEnabled()) {
                                log.debug("dispatch_get_global_queue32 identifier=0x{}, flags=0x{}", Integer.toHexString(identifier), Integer.toHexString(flags));
                            }
                            int QOS_CLASS_USER_INTERACTIVE = 0x21;
                            int QOS_CLASS_USER_INITIATED = 0x19;
                            int QOS_CLASS_DEFAULT = 0x15;
                            int QOS_CLASS_UTILITY = 0x11;
                            int QOS_CLASS_BACKGROUND = 0x9;
                            int DISPATCH_QUEUE_PRIORITY_DEFAULT = 0x0;
                            if (identifier == QOS_CLASS_BACKGROUND ||
                                    identifier == QOS_CLASS_DEFAULT ||
                                    identifier == QOS_CLASS_USER_INITIATED ||
                                    identifier == QOS_CLASS_UTILITY ||
                                    identifier == QOS_CLASS_USER_INTERACTIVE) {
                                context.setR0(DISPATCH_QUEUE_PRIORITY_DEFAULT);
                            }
                            return HookStatus.RET(emulator, old);
                        }
                    });
                }
            }
            return _dispatch_get_global_queue.peer;
        }
        switch (symbolName) {
            case "_objc_unsafeClaimAutoreleasedReturnValue":
                if (_objc_unsafeClaimAutoreleasedReturnValue == null) {
                    _objc_unsafeClaimAutoreleasedReturnValue = svcMemory.registerSvc(emulator.is64Bit() ? new Arm64Svc("objc_unsafeClaimAutoreleasedReturnValue") {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            RegisterContext context = emulator.getContext();
                            return context.getLongArg(0);
                        }
                    } : new ArmSvc() {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            RegisterContext context = emulator.getContext();
                            return context.getIntArg(0);
                        }
                    });
                }
                return _objc_unsafeClaimAutoreleasedReturnValue.peer;
            case "_os_unfair_lock_lock":
                if (_os_unfair_lock_lock == null) {
                    _os_unfair_lock_lock = svcMemory.registerSvc(new ArmSvc() { // 64-bit code has UnfairLocks
                        @Override
                        public long handle(Emulator<?> emulator) {
                            return 0;
                        }
                    });
                }
                return _os_unfair_lock_lock.peer;
            case "_os_unfair_lock_unlock":
                if (_os_unfair_lock_unlock == null) {
                    _os_unfair_lock_unlock = svcMemory.registerSvc(new ArmSvc() { // 64-bit code has UnfairLocks
                        @Override
                        public long handle(Emulator<?> emulator) {
                            return 0;
                        }
                    });
                }
                return _os_unfair_lock_unlock.peer;
            case "_objc_readClassPair":
                if (_objc_readClassPair == null) {
                    _objc_readClassPair = svcMemory.registerSvc(emulator.is64Bit() ? new Arm64Svc("objc_readClassPair") {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            throw new UnsupportedOperationException();
                        }

                        @Override
                        public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                            try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                                KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                                        "nop",
                                        "ret"));
                                byte[] code = encoded.getMachineCode();
                                UnidbgPointer pointer = svcMemory.allocate(code.length, "objc_readClassPair");
                                pointer.write(0, code, 0, code.length);
                                return pointer;
                            }
                        }
                    } : new ArmSvc() {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            throw new UnsupportedOperationException();
                        }

                        @Override
                        public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                            try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm, KeystoneMode.Arm)) {
                                KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                                        "nop",
                                        "bx lr"));
                                byte[] code = encoded.getMachineCode();
                                UnidbgPointer pointer = svcMemory.allocate(code.length, "objc_readClassPair");
                                pointer.write(0, code, 0, code.length);
                                return pointer;
                            }
                        }
                    });
                }
                return old == WEAK_BIND ? _objc_readClassPair.peer : 0;
        }
        return 0;
    }
}
