package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.AndroidSyscallHandler;

import java.util.HashMap;
import java.util.Map;

/**
 * What the process of an app has one of: its directory, and objects that are the same ones each time.
 */
final class RunningApp {

    private final BaseVM vm;

    RunningApp(BaseVM vm) {
        this.vm = vm;
    }

    /**
     * @param name of one in the directory that only this app has, such as "files", or null for that directory itself
     * @return its path, which <code>/data/data</code> leads to as well
     */
    String getDataDirectory(String name) {
        int sdk = ((AndroidSyscallHandler) vm.getEmulator().getSyscallHandler()).getSdk();
        String directory = (sdk < 23 ? "/data/data/" : "/data/user/0/") + vm.getPackageName();
        return name == null ? directory : directory + "/" + name;
    }

    /**
     * As a Context does, which gives a directory that is there.
     */
    String createDirectory(String path) {
        vm.getEmulator().getFileSystem().mkdir(path, 0771); // nothing when it is there
        return path;
    }

    String getFilesDirectory() {
        return createDirectory(getDataDirectory("files"));
    }

    private DvmObject<?> application;

    DvmObject<?> getApplication() {
        if (application == null) {
            DvmClass wrapper = vm.resolveClass("android/content/ContextWrapper", vm.resolveClass("android/content/Context"));
            application = vm.resolveClass("android/app/Application", wrapper).newObject("android/app/ActivityThread->currentApplication()Landroid/app/Application;");
        }
        return application;
    }

    private final Map<Integer, DvmObject<?>> threads = new HashMap<>();

    /**
     * @param id of the thread, that of the process for the main thread
     */
    DvmObject<?> getThread(int id) {
        return threads.computeIfAbsent(id, key -> vm.resolveClass("java/lang/Thread").newObject(key));
    }

    private final Map<String, DvmObject<?>> preferences = new HashMap<>();

    DvmObject<?> getPreferences(String name) {
        return preferences.computeIfAbsent(name, key -> {
            String path = createDirectory(getDataDirectory("shared_prefs")) + "/" + name + ".xml";
            return vm.resolveClass("android/app/SharedPreferencesImpl", vm.resolveClass("android/content/SharedPreferences")).newObject(new Preferences(vm, path));
        });
    }

    private AppResources resources;

    AppResources getResources() {
        if (resources == null) {
            resources = new AppResources(vm);
        }
        return resources;
    }

}
