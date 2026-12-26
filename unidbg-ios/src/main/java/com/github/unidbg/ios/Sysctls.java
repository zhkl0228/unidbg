package com.github.unidbg.ios;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.IntBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The sysctls of a device by their names and by their numbers, with the values that it gave: those of /ios/sysctls.txt.
 */
final class Sysctls {

    static final class Sysctl {
        final String name;
        final int[] number;
        private final byte[] value;

        private Sysctl(String name, int[] number, byte[] value) {
            this.name = name;
            this.number = number;
            this.value = value;
        }

        byte[] getValue() {
            return value.clone();
        }

        /** @return the number that an int or a quad holds */
        long getLong() {
            ByteBuffer buffer = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN);
            return value.length == 4 ? buffer.getInt() : buffer.getLong();
        }
    }

    private static final Map<String, Sysctl> BY_NAME = new HashMap<>();
    private static final Map<IntBuffer, Sysctl> BY_NUMBER = new HashMap<>();

    static {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(Sysctls.class.getResourceAsStream("/ios/sysctls.txt")), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.startsWith("#")) {
                    String[] fields = line.split(" ", 3);
                    String[] numbers = fields[1].split("\\.");
                    int[] number = new int[numbers.length];
                    for (int i = 0; i < number.length; i++) {
                        number[i] = Integer.parseInt(numbers[i]);
                    }
                    Sysctl sysctl = new Sysctl(fields[0], number, parse(fields[2]));
                    BY_NAME.put(sysctl.name, sysctl);
                    BY_NUMBER.put(IntBuffer.wrap(number), sysctl);
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] parse(String value) {
        if (value.startsWith("\"")) {
            return ofText(value.substring(1, value.length() - 1));
        } else if (value.startsWith("4:")) {
            return ofInts(Integer.parseInt(value.substring(2)));
        } else if (value.startsWith("8:")) {
            return ofLong(Long.parseLong(value.substring(2)));
        }
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    /** @return null when there is none of that name */
    static Sysctl find(String name) {
        return BY_NAME.get(name);
    }

    /** @return null when there is none of that number */
    static Sysctl find(int[] number) {
        return BY_NUMBER.get(IntBuffer.wrap(number));
    }

    static byte[] ofText(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return Arrays.copyOf(bytes, bytes.length + 1);
    }

    static byte[] ofInts(int... values) {
        ByteBuffer buffer = ByteBuffer.allocate(values.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int value : values) {
            buffer.putInt(value);
        }
        return buffer.array();
    }

    static byte[] ofLong(long value) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    private Sysctls() {
    }

}
