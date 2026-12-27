package com.github.unidbg.unix.syscall;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The names of system calls by their numbers. The resource has a line for each call: the name, then the number, or the ones
 * of several architectures with "-" for one that does not have the call.
 */
public final class SyscallNames {

    private final Map<Integer, String> names = new HashMap<>();

    /**
     * @param column of the number in the line, from 1 on
     */
    public SyscallNames(String resource, int column) {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(SyscallNames.class.getResourceAsStream(resource)), StandardCharsets.UTF_8))) {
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
    }

    public boolean contains(String name) {
        return names.containsValue(name);
    }

    /**
     * @return null for a number that no call has
     */
    public String get(int number) {
        return names.get(number);
    }

}
