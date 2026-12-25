package com.github.unidbg.virtualmodule.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.ArmHook;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.NestedRun;
import com.github.unidbg.arm.context.EditableArm32RegisterContext;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

public class SystemProperties extends VirtualModule<Void> {

    private static final Logger log = LoggerFactory.getLogger(SystemProperties.class);

    public SystemProperties(Emulator<?> emulator, Void extra) {
        super(emulator, extra, "libsystemproperties.so");
    }

    @Override
    protected void onInitialize(Emulator<?> emulator, Void extra, Map<String, UnidbgPointer> symbols) {
        boolean is64Bit = emulator.is64Bit();
        SvcMemory svcMemory = emulator.getSvcMemory();
        symbols.put("__system_property_read_callback", svcMemory.registerSvc(is64Bit ? new Arm64Hook() {
            @Override
            public HookStatus hook(Emulator<?> emulator) {
                EditableArm64RegisterContext context = emulator.getContext();
                Pointer callback = context.getPointerArg(1);
                long[] arguments = getCallbackArguments(context);
                for (int i = 0; i < arguments.length; i++) {
                    context.setXLong(i, arguments[i]);
                }
                return HookStatus.RET(emulator, UnidbgPointer.nativeValue(callback));
            }
        } : new ArmHook() {
            @Override
            protected HookStatus hook(Emulator<?> emulator) throws NestedRun {
                EditableArm32RegisterContext context = emulator.getContext();
                Pointer callback = context.getPointerArg(1);
                long[] arguments = getCallbackArguments(context);
                context.setR0((int) arguments[0]);
                context.setR1((int) arguments[1]);
                context.setR2((int) arguments[2]);
                context.setR3((int) arguments[3]);
                return HookStatus.RET(emulator, UnidbgPointer.nativeValue(callback));
            }
        }));
    }

    /**
     * @return the cookie, the name, the value and the serial of the property
     */
    private static long[] getCallbackArguments(RegisterContext context) {
        Pointer pi = context.getPointerArg(0);
        Pointer cookie = context.getPointerArg(2);
        log.debug("__system_property_read_callback pi={}, callback={}, cookie={}", pi, context.getPointerArg(1), cookie);
        Pointer name = pi.share(SystemPropertyHook.PROP_VALUE_MAX + 4);
        Pointer value = pi.share(4);
        return new long[] {UnidbgPointer.nativeValue(cookie), UnidbgPointer.nativeValue(name), UnidbgPointer.nativeValue(value), pi.getInt(0)};
    }

}
