package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.ipa.SymbolResolver;
import org.junit.Test;

import java.io.IOException;

/**
 * Code that the current Swift compiler makes for iOS 15. The functions are in src/test/native/swift_functions.swift.
 */
public class SwiftFunctionsTest extends AbstractNativeTest {

    public SwiftFunctionsTest() {
        super("libswift_functions.dylib");
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        Emulator<DarwinFileIO> emulator = super.createEmulator(factory);
        emulator.getMemory().addHookListener(new SymbolResolver(emulator));
        return emulator;
    }

    @Test
    public void language() throws IOException {
        check("swift_strings", "swift_types", "swift_errors", "swift_objc");
    }

    @Test
    public void foundation() throws IOException {
        check("swift_json", "swift_values", "swift_queues", "swift_queue_types");
    }

    @Test
    public void tasks() throws IOException {
        check("swift_tasks", "swift_task_groups", "swift_task_sleep", "swift_continuations", "swift_main_actor");
    }

}
