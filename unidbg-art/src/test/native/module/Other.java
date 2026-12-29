package com.example.module;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/** The second class of the module. */
public class Other implements IXposedHookLoadPackage {

    @Override
    public void handleLoadPackage(LoadPackageParam param) {
        Module.LOG.add("other " + param.packageName);
    }

}
