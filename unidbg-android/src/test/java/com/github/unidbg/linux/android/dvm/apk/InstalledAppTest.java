package com.github.unidbg.linux.android.dvm.apk;

import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.spi.InitFunctionListener;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.rules.Timeout;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;

/** The files of an app where the system installs it, and its user. The functions are in src/test/native/android/installed_app.c. */
public class InstalledAppTest extends AbstractJni {

    private static final String DIRECTORY = "/data/app/com.github.unidbg.noresources-1/";

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Rule
    public final Timeout timeout = new Timeout(2, TimeUnit.MINUTES);

    private interface Check {
        void check(AndroidApp app);
    }

    private void check(boolean is64Bit, int sdk, Check check) throws IOException {
        File dir = folder.newFolder();
        String abi = is64Bit ? "arm64-v8a" : "armeabi-v7a";
        File base = new File(dir, "base.apk");
        createApk(base, "no_resources", abi, "libinstalled_app.so", "libinit_steps.so", "libprocess_files.so");
        createApk(new File(dir, "config.apk"), "split", abi, "libsymbol_versions.so");
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            try (AndroidApp app = AndroidApp.builder(base).addBackendFactory(factory).setSdk(sdk).setRootDir(folder.newFolder()).open()) {
                check.check(app);
            }
        }
    }

    private void check(int expected, String function, int... sdks) throws IOException {
        check("installed_app", expected, function, sdks);
    }

    private void check(String library, int expected, String function, int... sdks) throws IOException {
        for (int sdk : sdks) {
            for (boolean is64Bit : new boolean[]{true, false}) {
                if (is64Bit ? sdk >= 23 : sdk <= 23) {
                    check(is64Bit, sdk, app -> {
                        app.loadLibrary(library);
                        assertEquals(function + ", sdk " + sdk + ", 64-bit: " + is64Bit, expected, app.call(function).intValue());
                    });
                }
            }
        }
    }

    private static void createApk(File file, String sample, String abi, String... libraries) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        for (String library : libraries) {
            files.put("lib/" + abi + "/" + library, FileUtils.readFileToByteArray(new File("src/test/native/android/libs/" + abi, library)));
        }
        SplitApkTest.create(file, sample, files);
    }

    @Test
    public void files() throws IOException {
        check(11111, "files", 19, 23, 36);
    }

    @Test
    public void directories() throws IOException {
        check(11111, "directories", 19, 23, 36);
    }

    @Test
    public void fromArchive() throws IOException {
        check(11111, "from_archive", 23, 36);
    }

    @Test
    public void symbolVersions() throws IOException {
        check(111111, "symbol_versions", 36);
        check(true, 23, app -> {
            Module module = app.loadLibrary("symbol_versions");
            assertEquals(2, app.call(module, module.findSymbolByName("answer", false).getAddress() - module.base).intValue());
        });
    }

    /** The functions are in src/test/native/android/process_files.c, as those of the next tests. */
    @Test
    public void user() throws IOException {
        check("process_files", 111111, "app_identity", 19, 23, 36);
    }

    @Test
    public void blockedSignals() throws IOException {
        check("process_files", 111, "app_signals", 19, 23, 36);
    }

    @Test
    public void owners() throws IOException {
        check("process_files", 1111111, "app_files", 19, 23, 36);
    }

    @Test
    public void systemCallFilter() throws IOException {
        check("process_files", 1, "app_filter", 19, 23);
        check("process_files", 11, "app_filter", 36);
    }

    /** The first function changes which ones come after it. */
    @Test
    public void initFunctions() throws IOException {
        check(123, "init_steps", 19, 23, 36);
        for (boolean is64Bit : new boolean[]{true, false}) {
            for (boolean fromJava : new boolean[]{true, false}) {
                check(is64Bit, 23, app -> {
                    List<String> events = new ArrayList<>();
                    app.getEmulator().getMemory().addModuleListener((emulator, module) -> {
                        if (module.name.equals("libinit_steps.so")) {
                            module.setInitFunctionListener(new Events(events));
                        }
                    });
                    if (fromJava) {
                        app.loadLibrary("init_steps");
                        assertEquals(123, app.call("get_steps").intValue());
                    } else {
                        app.loadLibrary("installed_app");
                        assertEquals(123, app.call("init_steps").intValue());
                    }
                    assertEquals(Arrays.asList("0 first", "0 first done", "1 second", "1 second done", "2 third", "2 third done"), events);
                });
            }
        }
    }

    private static final class Events implements InitFunctionListener {
        private final List<String> events;
        Events(List<String> events) {
            this.events = events;
        }
        @Override
        public void onPreCallInitFunction(Module module, long initFunction, int index) {
            Symbol symbol = module.findClosestSymbolByAddress(initFunction, false);
            events.add(index + " " + symbol.getName());
        }
        @Override
        public void onPostCallInitFunction(Module module, long initFunction, int index) {
            onPreCallInitFunction(module, initFunction, index);
            events.add(events.remove(events.size() - 1) + " done");
        }
    }

    @Test
    public void toJava() throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            check(is64Bit, 23, app -> {
                BaseVM vm = (BaseVM) app.getVM();
                String base = DIRECTORY + "base.apk";
                for (String name : new String[]{"android/app/Application", "android/app/Activity", "android/content/ContextWrapper", "android/content/Context"}) {
                    DvmObject<?> context = vm.resolveClass(name).newObject(null);
                    assertEquals(base, callObjectMethod(vm, context, name + "->getPackageCodePath()Ljava/lang/String;", null).getValue());
                    assertEquals(base, callObjectMethodV(vm, context, name + "->getPackageResourcePath()Ljava/lang/String;", null).getValue());
                    DvmObject<?> info = callObjectMethodV(vm, context, name + "->getApplicationInfo()Landroid/content/pm/ApplicationInfo;", null);
                    assertEquals(base, getField(vm, info, "sourceDir"));
                    assertEquals(base, getField(vm, info, "publicSourceDir"));
                    assertEquals(DIRECTORY + (is64Bit ? "lib/arm64" : "lib/arm"), getField(vm, info, "nativeLibraryDir"));
                    assertEquals("com.github.unidbg.noresources", getField(vm, info, "packageName"));
                    assertEquals(10100, getIntField(vm, info, "android/content/pm/ApplicationInfo->uid:I"));
                }
                DvmClass process = vm.resolveClass("android/os/Process");
                assertEquals(10100, callStaticIntMethod(vm, process, "android/os/Process->myUid()I", null));
                assertEquals(app.getEmulator().getPid(), callStaticIntMethodV(vm, process, "android/os/Process->myPid()I", null));
            });
        }
    }

    private Object getField(BaseVM vm, DvmObject<?> info, String name) {
        return getObjectField(vm, info, "android/content/pm/ApplicationInfo->" + name + ":Ljava/lang/String;").getValue();
    }

}
