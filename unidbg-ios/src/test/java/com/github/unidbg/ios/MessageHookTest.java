package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.hook.HookLoader;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import org.junit.Test;

import java.io.File;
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
    public void skip() {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(new File(AbstractNativeTest.BINARIES, "libobjc_classes_13.dylib")).addBackendFactory(factory).open()) {
                app.load();
                ObjcObject array = app.callObjc("NSArray", "arrayWithObject:", app.getObjC().newString("element"));

                List<String> messages = new ArrayList<>();
                String[] skipped = {null};
                HookLoader.load(app.getEmulator()).hookObjcMsgSend((emulator, systemClass, className, cmd, lr) -> {
                    assertTrue(systemClass);
                    messages.add(className + " " + cmd);
                    return cmd.equals(skipped[0]);
                });
                assertEquals("(\n    element\n)", array.invoke("description"));
                assertTrue(messages.toString(), messages.contains("__NSArrayI descriptionWithLocale:indent:"));

                messages.clear();
                skipped[0] = "descriptionWithLocale:indent:";
                assertNull(array.invoke("description"));
                assertEquals("[__NSArrayI descriptionWithLocale:indent:]", messages.toString());
            }
        }
    }

}
