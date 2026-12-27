package com.github.unidbg.linux.android;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.linux.AndroidSyscallHandler;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * The system properties for Java: the same ones that libc.so of the guest finds, from a {@link SystemPropertyProvider} or from
 * the file that the system has them in.
 */
public final class SystemProperties {

    private static final String KEY = SystemProperties.class.getName();
    private static final String FILE = "/dev/__properties__";

    /**
     * prop_area: how much of it is used, a serial, the magic number and the version, and room up to where the data begins.
     */
    private static final int MAGIC = 0x504f5250, VERSION = 0xfc6ed0ab;
    private static final int DATA = 128;

    public static SystemProperties of(Emulator<?> emulator) {
        SystemProperties properties = emulator.get(KEY);
        if (properties == null) {
            properties = new SystemProperties((AndroidEmulator) emulator);
            emulator.set(KEY, properties);
        }
        return properties;
    }

    private final AndroidEmulator emulator;
    private SystemPropertyProvider provider;
    private Map<String, String> properties;

    private SystemProperties(AndroidEmulator emulator) {
        this.emulator = emulator;
    }

    void setProvider(SystemPropertyProvider provider) {
        this.provider = provider;
    }

    /**
     * @return null when there is no such property
     */
    public String get(String name) {
        String value = provider == null ? null : provider.getProperty(name);
        return value == null ? getProperties().get(name) : value;
    }

    /**
     * @return the other value also for an empty one, as android.os.SystemProperties does
     */
    public String get(String name, String defaultValue) {
        String value = get(name);
        return value == null || value.isEmpty() ? defaultValue : value;
    }

    private Map<String, String> getProperties() {
        if (properties == null) {
            properties = new HashMap<>();
            byte[] data = ((AndroidSyscallHandler) emulator.getSyscallHandler()).readFile(emulator, FILE);
            if (data == null) {
                throw new UnsupportedOperationException(FILE + " is no file that can be read");
            }
            ByteBuffer area = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            if (area.getInt(8) != MAGIC || area.getInt(12) != VERSION) {
                throw new UnsupportedOperationException(FILE + " has the magic number 0x" + Integer.toHexString(area.getInt(8)) + " and the version 0x" + Integer.toHexString(area.getInt(12)));
            }
            addNode(area, DATA);
        }
        return properties;
    }

    /**
     * prop_bt: the length of its part of the name, where its property is, the nodes before and after it among those of the same
     * level, and the one below it. All of them are counted from the data, and 0 for none.
     */
    private void addNode(ByteBuffer area, int offset) {
        int info = area.getInt(offset + 4);
        if (info != 0) {
            addProperty(area, DATA + info);
        }
        for (int link = 8; link <= 16; link += 4) {
            int node = area.getInt(offset + link);
            if (node != 0) {
                addNode(area, DATA + node);
            }
        }
    }

    private void addProperty(ByteBuffer area, int info) {
        boolean isLong = (area.getInt(info) & SystemPropertyHook.LONG_FLAG) != 0;
        int value = isLong ? area.getInt(info + SystemPropertyHook.INFO_LONG_VALUE) : SystemPropertyHook.INFO_VALUE;
        properties.put(getString(area, info + SystemPropertyHook.INFO_NAME), getString(area, info + value));
    }

    private static String getString(ByteBuffer area, int offset) {
        int end = offset;
        while (area.get(end) != 0) {
            end++;
        }
        return new String(area.array(), offset, end - offset, StandardCharsets.UTF_8);
    }

}
