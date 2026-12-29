package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Test;

import java.io.IOException;

/**
 * Children that go on running beside their parent. The functions are in src/test/native/processes.c.
 */
public class DarwinProcessesTest extends AbstractNativeTest {

    public DarwinProcessesTest() {
        super("libprocesses.dylib");
    }

    /**
     * Only a program that is not in the sandbox of an app can make a child.
     */
    @Override
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        builder.setSyscallHandler(svcMemory -> new ARM64SyscallHandler(svcMemory) {
            @Override
            protected boolean isSandboxed() {
                return false;
            }
        });
    }

    @Test
    public void ownMemory() throws IOException {
        check("own_memory");
    }

    @Test
    public void talks() throws IOException {
        check("talks");
    }

    @Test
    public void ends() throws IOException {
        check("crashes", "ends_by_signal", "leaves_with_exit");
    }

    @Test
    public void signals() throws IOException {
        check("signals");
    }

    @Test
    public void waits() throws IOException {
        check("ignored_children", "asks_for_children");
    }

    @Test
    public void sharedMemory() throws IOException {
        check("shared_memory");
    }

    @Test
    public void sharedLocks() throws IOException {
        check("shared_locks");
    }

    @Test
    public void grandchildren() throws IOException {
        check("grandchildren");
    }

    @Test
    public void sharedFiles() throws IOException {
        check("shared_files");
    }

    @Test
    public void recordLocks() throws IOException {
        check("record_locks");
    }

    @Test
    public void threads() throws IOException {
        check("threads");
    }

    @Test
    public void mappings() throws IOException {
        check("mappings");
    }

    @Test
    public void groups() throws IOException {
        check("groups");
    }

    @Test
    public void handlersOfFork() throws IOException {
        check("at_fork");
    }

    @Test
    public void vfork() throws IOException {
        check("child_of_vfork");
    }

    @Test
    public void ports() throws IOException {
        check("own_ports");
    }

    @Test
    public void events() throws IOException {
        check("events_of_child");
    }

    @Test
    public void descriptions() throws IOException {
        check("descriptions");
    }

}
