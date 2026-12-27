package com.github.unidbg.linux.syscall;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The names of the system calls of Linux by their numbers, from android/syscalls.txt.
 */
public final class SyscallNames {

    private static final Map<Integer, String> ARM = read(1);
    private static final Map<Integer, String> ARM64 = read(2);

    private SyscallNames() {
    }

    private static Map<Integer, String> read(int column) {
        Map<Integer, String> names = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(SyscallNames.class.getResourceAsStream("/android/syscalls.txt")), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] columns = line.split(" ");
                if (!line.startsWith("#") && !"-".equals(columns[column])) {
                    names.put(Integer.parseInt(columns[column]), columns[0]);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return names;
    }

    /**
     * @return null for a number that Linux does not have
     */
    public static String get(boolean is64Bit, int number) {
        return (is64Bit ? ARM64 : ARM).get(number);
    }

}
