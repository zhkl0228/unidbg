package com.example.lsposed;

import io.github.libxposed.api.XposedModule;

/** Hears no more once the module is loaded. */
public class Detached extends XposedModule {

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        Entry.LOG.add("detached " + param.getProcessName());
        detach();
    }

    @Override
    public void onPackageLoaded(PackageLoadedParam param) {
        Entry.LOG.add("detached package");
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        Entry.LOG.add("detached ready");
    }

}
