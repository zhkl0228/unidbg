package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.classdump.ClassDumper;
import com.github.unidbg.ios.objc.NSBlock;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;

/**
 * Blocks that Java implements, called by the methods of Foundation.
 */
public class NSBlockTest {

    private Emulator<DarwinFileIO> emulator;
    private ObjC objc;

    private void check(Runnable check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                this.emulator = emulator;
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver().setOverride());
                ((MachOLoader) memory).setObjcRuntime(true);
                ClassDumper.getInstance(emulator); // its library uses Foundation
                objc = ObjC.getInstance(emulator);
                check.run();
            }
        }
    }

    private ObjcObject array(String... strings) {
        ObjcObject array = objc.getClass("NSMutableArray").callObjc("array");
        for (String string : strings) {
            array.call("addObject:", objc.newString(string));
        }
        return array;
    }

    private static List<String> strings(ObjcObject array) {
        List<String> list = new ArrayList<>();
        for (ObjcObject object : array.toNSArray()) {
            list.add(object.toNSString().getString());
        }
        return list;
    }

    /** With arguments, one of them a pointer to write to. */
    @Test
    public void enumerate() throws IOException {
        check(() -> {
            List<String> seen = new ArrayList<>();
            NSBlock block = objc.newBlock((emulator, arguments) -> {
                ObjcObject object = ObjcObject.create(emulator, arguments.getPointerArg(1));
                seen.add(object.toNSString().getString());
                assertEquals(seen.size() - 1, arguments.getLongArg(2));
                arguments.getPointerArg(3).setByte(0, (byte) (seen.size() == 2 ? 1 : 0));
                return 0;
            });
            array("a", "b", "c").call("enumerateObjectsUsingBlock:", block);
            assertEquals(Arrays.asList("a", "b"), seen);
        });
    }

    /** With a result that the caller uses. */
    @Test
    public void sort() throws IOException {
        check(() -> {
            NSBlock longerFirst = objc.newBlock((emulator, arguments) -> {
                int left = ObjcObject.create(emulator, arguments.getPointerArg(1)).callObjcInt("length");
                int right = ObjcObject.create(emulator, arguments.getPointerArg(2)).callObjcInt("length");
                return Integer.compare(right, left);
            });
            ObjcObject sorted = array("a", "ccc", "bb").callObjc("sortedArrayUsingComparator:", longerFirst);
            assertEquals(Arrays.asList("ccc", "bb", "a"), strings(sorted));
        });
    }

    /** One that the callee copies and calls later. */
    @Test
    public void copied() throws IOException {
        check(() -> {
            int[] calls = {0};
            NSBlock block = objc.newBlock((emulator, arguments) -> {
                calls[0]++;
                return 0;
            });
            ObjcObject operation = objc.getClass("NSBlockOperation").callObjc("blockOperationWithBlock:", block);
            operation.call("addExecutionBlock:", block);
            assertEquals(0, calls[0]);
            assertEquals(2, operation.callObjc("executionBlocks").callObjcInt("count"));
        });
    }
}
