package com.github.unidbg.ios;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.NativeLong;
import com.sun.jna.Platform;
import com.sun.jna.ptr.NativeLongByReference;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.stream.IntStream;

/**
 * The sysctls of the macOS that this runs on, with the values that they have at the moment.
 */
final class HostSysctls extends Sysctls {

    private interface LibC extends Library {
        LibC INSTANCE = Native.load(Platform.C_LIBRARY_NAME, LibC.class);

        int sysctl(int[] number, int count, byte[] value, NativeLongByReference size, byte[] newValue, NativeLong newSize);
    }

    /** What the first two numbers ask about the ones behind them, or about a name. */
    private static final int CTL_UNSPEC = 0, SYSCTL_NAME = 1, SYSCTL_NAME2OID = 3, SYSCTL_OIDFMT = 4;
    private static final int CTL_MAXNAME = 12;
    private static final int CTLTYPE = 0xf, CTLTYPE_NODE = 1, CTLTYPE_OPAQUE = 5;

    @Override
    Sysctl find(String name) {
        byte[] number = read(name.getBytes(StandardCharsets.UTF_8), CTL_UNSPEC, SYSCTL_NAME2OID);
        if (number == null) {
            return null;
        }
        int[] numbers = new int[number.length / 4];
        ByteBuffer.wrap(number).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(numbers);
        return find(name, numbers);
    }

    @Override
    Sysctl find(int[] number) {
        byte[] name = read(null, ask(SYSCTL_NAME, number));
        return name == null ? null : find(new String(name, 0, name.length - 1, StandardCharsets.UTF_8), number);
    }

    /**
     * @return null for what the program does not get from the Mac: lists of its processes and connections, and features of its CPU
     * that the backend does not have
     */
    private static Sysctl find(String name, int[] number) {
        byte[] format = read(null, ask(SYSCTL_OIDFMT, number));
        if (format == null) {
            return null;
        }
        int type = format[0] & CTLTYPE;
        if ((type == CTLTYPE_NODE || type == CTLTYPE_OPAQUE || name.startsWith("hw.optional.")) && IPHONE.find(name) == null) {
            return null;
        }
        byte[] value = read(null, number);
        return value == null ? null : new Sysctl(name, number, value);
    }

    private static int[] ask(int question, int[] number) {
        return IntStream.concat(IntStream.of(CTL_UNSPEC, question), Arrays.stream(number)).toArray();
    }

    /**
     * @return null when there is no such sysctl
     */
    private static byte[] read(byte[] input, int... number) {
        NativeLong inputSize = new NativeLong(input == null ? 0 : input.length);
        NativeLongByReference size = new NativeLongByReference(new NativeLong(CTL_MAXNAME * 4)); // of a name, whose size is not told
        if (input == null && LibC.INSTANCE.sysctl(number, number.length, null, size, null, inputSize) != 0) {
            return null;
        }
        byte[] value = new byte[size.getValue().intValue()];
        return LibC.INSTANCE.sysctl(number, number.length, value, size, input, inputSize) == 0 ? Arrays.copyOf(value, size.getValue().intValue()) : null;
    }

}
