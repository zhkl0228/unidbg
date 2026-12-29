package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.HookLoader;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * The messages that the guest sends, of which the harness is told and which it can skip.
 */
public class MessageHookTest {

    @Test
    public void skip() throws IOException {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver());
                memory.load(new File("src/test/resources/example_binaries/libobjc_classes_13.dylib"));
                ObjC objc = ObjC.getInstance(emulator);
                ObjcObject array = objc.getClass("NSArray").callObjc("arrayWithObject:", objc.newString("element"));

                List<String> messages = new ArrayList<>();
                String[] skipped = {null};
                HookLoader.load(emulator).hookObjcMsgSend((emu, systemClass, className, cmd, lr) -> {
                    assertTrue(systemClass);
                    messages.add(className + " " + cmd);
                    return cmd.equals(skipped[0]);
                });
                assertEquals("(\n    element\n)", array.callObjc("description").toNSString().getString());
                assertTrue(messages.toString(), messages.contains("__NSArrayI descriptionWithLocale:indent:"));

                messages.clear();
                skipped[0] = "descriptionWithLocale:indent:";
                assertNull(array.callObjc("description"));
                assertNull(emulator.getFailure());
                assertEquals("[__NSArrayI descriptionWithLocale:indent:]", messages.toString());
            }
        }
    }

}
