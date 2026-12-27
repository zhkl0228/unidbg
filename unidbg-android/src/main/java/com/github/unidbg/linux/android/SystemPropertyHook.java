package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.ArmHook;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.context.EditableArm32RegisterContext;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Gives the guest the system properties of a {@link SystemPropertyProvider} in place of those of the system.
 */
public class SystemPropertyHook implements HookListener {

    private static final Logger log = LoggerFactory.getLogger(SystemPropertyHook.class);

    public static final int PROP_VALUE_MAX = 92;
    private static final int PROP_NAME_MAX = 32;

    /**
     * prop_info: the serial, which has the length of the value in the top byte, the value, and the name.
     */
    static final int INFO_VALUE = 4;
    static final int INFO_NAME = INFO_VALUE + PROP_VALUE_MAX;

    /**
     * Since Android 8 the value can be longer. Then there is a message in its place, and where it is, counted from the prop_info.
     */
    static final int LONG_FLAG = 1 << 16;
    static final int INFO_LONG_VALUE = INFO_VALUE + 56;
    private static final String LONG_MESSAGE = "Must use __system_property_read_callback() to read";

    private final Emulator<?> emulator;

    public SystemPropertyHook(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    @Override
    public long hook(SvcMemory svcMemory, String libraryName, String symbolName, final long old) {
        if (!"libc.so".equals(libraryName)) {
            return 0;
        }
        switch (symbolName) {
            case "__system_property_get":
                return register(svcMemory, symbolName, context -> read(old, context.getPointerArg(0).getString(0), null, context.getPointerArg(1)));
            case "__system_property_read":
                return register(svcMemory, symbolName, context -> read(old, context.getPointerArg(0).getString(INFO_NAME), context.getPointerArg(1), context.getPointerArg(2)));
            case "__system_property_find":
                return registerFind(svcMemory, old);
            default:
                return 0;
        }
    }

    private long register(SvcMemory svcMemory, String symbolName, Function<RegisterContext, HookStatus> function) {
        log.debug("Hook {}", symbolName);
        return svcMemory.registerSvc(emulator.is64Bit() ? new Arm64Hook() {
            @Override
            protected HookStatus hook(Emulator<?> emulator) {
                return function.apply(emulator.getContext());
            }
        } : new ArmHook() {
            @Override
            protected HookStatus hook(Emulator<?> emulator) {
                return function.apply(emulator.getContext());
            }
        }).peer;
    }

    private long registerFind(SvcMemory svcMemory, long old) {
        log.debug("Hook __system_property_find");
        return svcMemory.registerSvc(emulator.is64Bit() ? new Arm64Hook(true) {
            private String name;
            @Override
            protected HookStatus hook(Emulator<?> emulator) {
                name = getSearchedName(emulator);
                return HookStatus.RET(emulator, old);
            }
            @Override
            public void handlePostCallback(Emulator<?> emulator) {
                super.handlePostCallback(emulator);
                EditableArm64RegisterContext context = emulator.getContext();
                context.setXLong(0, UnidbgPointer.nativeValue(find(name, context.getPointerArg(0))));
            }
        } : new ArmHook(true) {
            private String name;
            @Override
            protected HookStatus hook(Emulator<?> emulator) {
                name = getSearchedName(emulator);
                return HookStatus.RET(emulator, old);
            }
            @Override
            public void handlePostCallback(Emulator<?> emulator) {
                super.handlePostCallback(emulator);
                EditableArm32RegisterContext context = emulator.getContext();
                context.setR0((int) UnidbgPointer.nativeValue(find(name, context.getPointerArg(0))));
            }
        }).peer;
    }

    private static String getSearchedName(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        String name = context.getPointerArg(0).getString(0);
        if (log.isDebugEnabled()) {
            log.debug("__system_property_find key={}, LR={}", name, context.getLRPointer());
        }
        if (log.isTraceEnabled()) {
            emulator.attach().debug("__system_property_find key=" + name);
        }
        return name;
    }

    /**
     * @param found the prop_info that libc.so has, null for none
     */
    private Pointer find(String name, Pointer found) {
        if (log.isDebugEnabled()) {
            log.debug("__system_property_find key={}, pi={}, value={}", name, found, found == null ? null : found.getString(INFO_VALUE));
        }
        if (propertyProvider == null) {
            return found;
        }
        Pointer replace = propertyProvider.__system_property_find(name);
        if (replace != null) {
            return replace;
        }
        String value = propertyProvider.getProperty(name);
        return value == null ? found : getInfo(name, value);
    }

    /**
     * The prop_info of the properties that the guest found, which has them as long as it runs.
     */
    private final Map<String, Pointer> infos = new HashMap<>();

    private Pointer getInfo(String name, String value) {
        byte[] data = toBytes(value);
        boolean isLong = isLong(name, value);
        Pointer info = infos.computeIfAbsent(isLong ? name + '=' + value : name, key -> {
            byte[] nameData = toBytes(name);
            Pointer pointer = emulator.getMemory().malloc(INFO_NAME + nameData.length + data.length, true).getPointer();
            pointer.write(INFO_NAME, nameData, 0, nameData.length);
            return pointer;
        });
        if (isLong) {
            int offset = INFO_NAME + toBytes(name).length;
            info.write(offset, data, 0, data.length);
            info.setInt(INFO_LONG_VALUE, offset);
            info.setString(INFO_VALUE, LONG_MESSAGE);
            info.setInt(0, LONG_MESSAGE.length() << 24 | LONG_FLAG);
        } else {
            info.write(INFO_VALUE, data, 0, data.length);
            info.setInt(0, (data.length - 1) << 24);
        }
        return info;
    }

    private static byte[] toBytes(String str) {
        byte[] data = str.getBytes(StandardCharsets.UTF_8);
        return Arrays.copyOf(data, data.length + 1);
    }

    /**
     * @return whether only __system_property_read_callback can give the value
     */
    private boolean isLong(String name, String value) {
        if (toBytes(value).length <= PROP_VALUE_MAX) {
            return false;
        }
        if (((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk() < 26) {
            throw new BackendException("invalid property value length: key=" + name + ", value=" + value);
        }
        return true;
    }

    /**
     * @param nameBuffer gets the name, null for none
     * @param valueBuffer gets the value, whose length the guest gets back
     */
    private HookStatus read(long old, String name, Pointer nameBuffer, Pointer valueBuffer) {
        String value = propertyProvider == null ? null : propertyProvider.getProperty(name);
        log.debug("__system_property_get key={}, value={}", name, value);
        if (value == null) {
            return HookStatus.RET(emulator, old);
        }
        if (nameBuffer != null) {
            nameBuffer.setString(0, name.substring(0, Math.min(name.length(), PROP_NAME_MAX - 1)));
        }
        byte[] data = toBytes(isLong(name, value) ? LONG_MESSAGE : value);
        valueBuffer.write(0, data, 0, data.length);
        return HookStatus.LR(emulator, data.length - 1);
    }

    private SystemPropertyProvider propertyProvider;

    public void setPropertyProvider(SystemPropertyProvider propertyProvider) {
        this.propertyProvider = propertyProvider;
        SystemProperties.of(emulator).setProvider(propertyProvider);
    }

}
