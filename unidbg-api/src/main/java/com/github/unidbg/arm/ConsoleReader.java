package com.github.unidbg.arm;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.NoSuchElementException;

/**
 * Reads the debugger's commands from the console a line at a time, and takes no byte past the line: what follows
 * stays in System.in, for the next command or for the stdin of the emulated program.
 */
final class ConsoleReader {

    private final ByteArrayOutputStream line = new ByteArrayOutputStream();

    /**
     * Blocks for a line. Throws NoSuchElementException at the end of the input, as Scanner does.
     */
    String readLine() throws IOException {
        while (true) {
            int b = System.in.read();
            if (b == -1) {
                if (line.size() == 0) {
                    throw new NoSuchElementException("No line found");
                }
                return takeLine();
            }
            if (b == '\n') {
                return takeLine();
            }
            line.write(b);
        }
    }

    /**
     * The line typed in full, without blocking; null while there is none. A part typed so far is kept for the next
     * call.
     */
    String pollLine() throws IOException {
        while (System.in.available() > 0) {
            int b = System.in.read();
            if (b == '\n') {
                return takeLine();
            }
            line.write(b);
        }
        return null;
    }

    private String takeLine() {
        String text = new String(line.toByteArray(), StandardCharsets.UTF_8);
        line.reset();
        return text;
    }

}
