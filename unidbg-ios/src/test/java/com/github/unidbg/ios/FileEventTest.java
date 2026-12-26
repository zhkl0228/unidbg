package com.github.unidbg.ios;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * What a kqueue tells of files, directories and processes, and reads and writes at an offset
 */
public class FileEventTest extends AbstractNativeTest {

    public FileEventTest() {
        super("libfile_events.dylib");
    }

    @Test
    public void inputAndOutput() throws IOException {
        check("file_input", "file_output");
    }

    @Test
    public void changes() throws IOException {
        check("file_changes", "directory_changes", "change_flags");
    }

    @Test
    public void positions() throws IOException {
        check("file_positions");
    }

    @Test
    public void processes() throws IOException {
        check("process_events");
    }

    @Test
    public void standardInput() throws IOException {
        InputStream in = System.in;
        System.setIn(new ByteArrayInputStream("line\n".getBytes(StandardCharsets.UTF_8)) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                int read = super.read(b, off, len);
                if (read == -1) {
                    reset(); // for the next backend
                }
                return read;
            }
        });
        try {
            check("standard_input");
        } finally {
            System.setIn(in);
        }
    }

    /** A call that waits does so in Java. */
    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("file_input", "file_output", "file_changes", "directory_changes", "file_positions", "process_events");
    }

}
