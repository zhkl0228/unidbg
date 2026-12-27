package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.DriverFileIO;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.IO;

import java.io.File;
import java.util.Collections;
import java.util.Map;

/**
 * Makes what lsd of iOS 7 to 9 gives to every process, whose UTType functions look for the types themselves: the database of Launch
 * Services. Each version has its own form of it, so it is the library of the firmware that makes it here, in a process of its own
 * with the functions that lsd has there. Later systems have lsd look, which is {@link com.github.unidbg.ios.mach.TypeService}.
 */
final class TypeDatabase {

    private static final String LIBRARY = "/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices";
    private static final int USER = 0; // whom the process has as well
    private static final int STORE_OFFSET = 0x28; // in an LSDatabase

    /**
     * @param firmware the directory with its files
     * @param app      the bundle of the program, or null
     * @param info     the Info.plist of the bundle
     * @return the bytes of the CSStore
     */
    static byte[] create(File firmware, String app, byte[] info) {
        try (Emulator<DarwinFileIO> emulator = new DarwinARM64Emulator("lsd", null, Collections.singletonList(new Unicorn2Factory(true)), DarwinARM64Emulator.FIRMWARE_ENV + firmware)) {
            emulator.getSyscallHandler().addIOResolver((_emulator, path, oflags) -> {
                if (IO.STDOUT.equals(path) || IO.STDERR.equals(path)) { // which launchd gives a daemon as well
                    return FileResult.success(DriverFileIO.create(_emulator, oflags, "/dev/null"));
                }
                if (path.equals(app)) {
                    return FileResult.success(new DirectoryFileIO(oflags, path, new DirectoryFileIO.DirectoryEntry(true, INFO)));
                }
                return path.equals(app + "/" + INFO) ? FileResult.success(new ByteArrayFileIO(oflags, path, info)) : null;
            });
            emulator.getMemory().setLibraryResolver(new DarwinResolver());
            TypeDatabase database = new TypeDatabase(emulator);
            database.registerSystem();
            if (app != null) {
                database.registerApp(app, ((NSDictionary) PropertyListParser.parse(info)).get("CFBundleIdentifier").toString());
            }
            return database.getBytes();
        } catch (Exception e) {
            throw new IllegalStateException("The library of " + firmware + " makes no database of types", e);
        }
    }

    private static final String INFO = "Info.plist";

    private final Emulator<DarwinFileIO> emulator;
    private final int version;
    private final Map<String, Long> functions;
    private final UnidbgPointer result; // where a function puts what it makes
    private UnidbgPointer database;

    private TypeDatabase(Emulator<DarwinFileIO> emulator) {
        this.emulator = emulator;
        SharedCacheLoader loader = (SharedCacheLoader) emulator.getMemory();
        this.version = loader.getLibraryVersion();
        loader.dlopen(LIBRARY);
        this.functions = loader.getLocalSymbols(LIBRARY);
        MemoryBlock block = loader.malloc(emulator.getPointerSize(), true);
        this.result = block.getPointer();
    }

    private int call(String function, Object... arguments) {
        return Module.emulateFunction(emulator, functions.get(function), arguments).intValue();
    }

    private void check(String function, Object... arguments) {
        int status = call(function, arguments);
        if (status != 0) {
            throw new IllegalStateException(function + " fails with " + status);
        }
    }

    /**
     * With what the system declares, as when lsd does not find the file that it keeps.
     */
    private void registerSystem() {
        if (version == 9) {
            ObjC.getInstance(emulator).getClass("_LSDefaults").callObjc("sharedInstance").callObjc("setIsServer:", 1);
        } else {
            call("__LSSetEffectiveServerUID", USER);
        }
        check("__ZL19_LSCreateEmptyStorePPK9__CSStore", result);
        UnidbgPointer store = result.getPointer(0);
        if (version == 9) {
            check("__LSDatabaseCreate", null, null, USER, store, result);
        } else {
            check("__LSDatabaseCreate", null, null, store, result);
        }
        database = result.getPointer(0);
        check("__LSSetLocalDatabase", database);
        call("__ZL16_LSDatabaseCleanP10LSDatabase", database);
    }

    private void registerApp(String app, String identifier) {
        ObjC objc = ObjC.getInstance(emulator);
        ObjcObject description = objc.getClass("NSMutableDictionary").callObjc("dictionary");
        description.callObjc("setObject:forKey:", objc.newString(app), objc.newString("Path"));
        description.callObjc("setObject:forKey:", objc.newString(identifier), objc.newString("CFBundleIdentifier"));
        description.callObjc("setObject:forKey:", objc.newString("User"), objc.newString("ApplicationType"));
        check("_registerApplicationWithDictionary", description);
    }

    private byte[] getBytes() {
        UnidbgPointer store = database.getPointer(STORE_OFFSET);
        int size = call("_CSStoreGetBytesLength", store);
        return UnidbgPointer.pointer(emulator, Module.emulateFunction(emulator, functions.get("_CSStoreGetBytes"), store)).getByteArray(0, size);
    }

}
