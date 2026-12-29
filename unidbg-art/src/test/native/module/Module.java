package com.example.module;

import android.app.AndroidAppHelper;
import android.app.Application;
import android.content.Context;
import android.content.ContentResolver;
import android.content.res.XModuleResources;
import android.provider.Settings;

import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XSharedPreferences;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/** What XposedModuleTest loads. It hooks the app of ArtAppTest, whose Guest.check then does what a test asks the module for. */
public class Module implements IXposedHookZygoteInit, IXposedHookLoadPackage {

    static final List<String> LOG = new ArrayList<>();

    static native int answer();

    private String modulePath;
    private Class<?> guest;

    @Override
    public void initZygote(StartupParam param) {
        modulePath = param.modulePath;
        LOG.add("zygote " + param.modulePath + " " + param.startsSystemServer + " " + XposedBridge.getXposedVersion());
        XposedHelpers.findAndHookMethod("android.provider.Settings$Secure", null, "getString", ContentResolver.class, String.class, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                if (param.args[1].equals(Settings.Secure.ANDROID_ID)) {
                    param.setResult("from the module");
                }
            }
        });
    }

    @Override
    public void handleLoadPackage(LoadPackageParam param) {
        LOG.add(String.join(" ", "package", param.packageName, param.processName, param.appInfo.packageName, String.valueOf(param.isFirstApplication)));
        hookApplication();

        guest = XposedHelpers.findClass("com.example.Guest", param.classLoader);
        XposedHelpers.findAndHookMethod(guest, "check", String.class, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String text = (String) param.args[0];
                if (text.startsWith("module ")) {
                    param.setResult(answer(text.substring("module ".length())));
                } else if (text.equals("change")) {
                    param.args[0] = "changed";
                } else if (text.equals("throw")) {
                    param.setThrowable(new IllegalStateException("from the hook"));
                } else if (text.equals("fail")) {
                    throw new IllegalStateException("of the hook itself");
                }
            }
        });
        hookMix();
        XposedHelpers.findAndHookConstructor(guest, String.class, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                param.args[0] = param.args[0] + "!";
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                XposedHelpers.setLongField(param.thisObject, "number", 6);
                XposedHelpers.setAdditionalInstanceField(param.thisObject, "added", param.args[0]);
            }
        });
        XposedHelpers.findAndHookMethod(guest, "join", int.class, String[].class, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                param.setResult(param.getResult() + " " + XposedHelpers.getAdditionalInstanceField(param.thisObject, "added"));
            }
        });
        XposedHelpers.findAndHookMethod(guest, "fail", String.class, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                Throwable thrown = param.getThrowable();
                if (thrown.getMessage().equals("known")) {
                    param.setResult(null);
                }
            }
        });
        hookAdd();
        XposedHelpers.findAndHookMethod(guest, "back", int.class, new Watch("back", XC_MethodHook.PRIORITY_DEFAULT)); // which native code calls
        XposedHelpers.findAndHookMethod("com.example.Guest$Late", param.classLoader, "collect", String.class, new Watch("collect", XC_MethodHook.PRIORITY_DEFAULT));
    }

    /** A hook that sees each call and changes nothing. */
    private static class Watch extends XC_MethodHook {

        private final String name;

        Watch(String name, int priority) {
            super(priority);
            this.name = name;
        }

        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            LOG.add("before " + name + " " + Arrays.toString(param.args));
        }

        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            LOG.add("after " + name + " " + param.getResult());
        }
    }

    private static void hookApplication() {
        XposedHelpers.findAndHookMethod(Application.class, "attach", Context.class, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                LOG.add("attach " + param.thisObject.getClass().getName() + " " + XposedHelpers.getObjectField(param.thisObject, "state"));
            }
        });
        XposedHelpers.findAndHookMethod(Application.class, "onCreate", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                LOG.add("onCreate " + (param.thisObject == AndroidAppHelper.currentApplication()) + " " + param.args.length);
            }
        });
    }

    /** Has arguments of all types, in registers and on the stack. */
    private void hookMix() {
        XposedBridge.hookAllMethods(guest, "mix", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                StringBuilder types = new StringBuilder();
                for (Object arg : param.args) {
                    types.append(arg.getClass().getSimpleName().charAt(0));
                }
                LOG.add(param.method.getName() + " " + types + " " + Arrays.deepToString(param.args));
                ((int[]) param.args[7])[0] = 100;
                param.args[16] = 10; // which widens to a double
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                param.setResult((Double) param.getResult() + 1);
            }
        });
    }

    private XC_MethodHook.Unhook unhook;

    private void hookAdd() {
        XposedHelpers.findAndHookMethod(guest, "add", int.class, int.class, new Watch("late", XC_MethodHook.PRIORITY_LOWEST));
        XposedHelpers.findAndHookMethod(guest, "add", int.class, int.class, new Watch("early", XC_MethodHook.PRIORITY_HIGHEST));
        unhook = XposedHelpers.findAndHookMethod(guest, "add", int.class, int.class, new XC_MethodReplacement() {
            @Override
            protected Object replaceHookedMethod(MethodHookParam param) throws InvocationTargetException, IllegalAccessException {
                int sum = (Integer) XposedBridge.invokeOriginalMethod(param.method, null, param.args);
                return (short) (sum + 1); // which widens to an int
            }
        });
    }

    private String answer(String question) {
        switch (question) {
            case "log":
                String log = String.join("\n", LOG);
                LOG.clear();
                return log;
            case "resources":
                return XModuleResources.createInstance(modulePath, null).getString(0x7f010000);
            case "library":
                System.loadLibrary("module");
                return String.valueOf(answer());
            case "preferences":
                XSharedPreferences preferences = new XSharedPreferences("com.example.module", "settings");
                return preferences.getString("name", "none") + " " + preferences.getInt("number", 0);
            case "unhook":
                unhook.unhook();
                return unhook.getHookedMethod().getName();
            case "hash":
                XposedHelpers.findAndHookMethod(guest, "hash", int.class, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        param.setResult((Integer) param.getResult() * 2);
                    }
                });
                return "hooked";
            case "helpers":
                Object object = XposedHelpers.newInstance(guest, "new");
                XposedHelpers.setStaticIntField(guest, "count", 9);
                return XposedHelpers.callMethod(object, "join", 3, new String[]{"-"}) + " " + XposedHelpers.callStaticMethod(guest, "back", 8)
                        + " " + XposedHelpers.getStaticIntField(guest, "count");
            case "abstract":
                try {
                    XposedHelpers.findAndHookMethod(Runnable.class, "run", new Watch("abstract", XC_MethodHook.PRIORITY_DEFAULT));
                    return "hooked";
                } catch (IllegalArgumentException e) {
                    return e.getMessage();
                }
            case "missing":
                try {
                    XposedHelpers.findAndHookMethod(guest, "missing", new Watch("missing", XC_MethodHook.PRIORITY_DEFAULT));
                    return "hooked";
                } catch (NoSuchMethodError e) {
                    return e.getMessage();
                }
            default:
                throw new IllegalArgumentException(question);
        }
    }

}
