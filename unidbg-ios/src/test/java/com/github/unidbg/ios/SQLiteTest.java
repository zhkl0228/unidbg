package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The SQLite that goes over the one of iOS 7.1.2, and what it needs of the file system. The functions are in
 * src/test/native/sqlite.c.
 */
public class SQLiteTest extends AbstractNativeTest {

    public SQLiteTest() {
        super("libsqlite_test.dylib");
    }

    @Test
    public void inMemory() throws IOException {
        check("library", "statements", "language", "connections");
    }

    @Test
    public void files() throws IOException {
        check("journal", "write_ahead_log", "truncated");
    }

    @Test
    public void threads() throws IOException {
        check("threads");
    }

}
