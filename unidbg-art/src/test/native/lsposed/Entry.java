package com.example.lsposed;

import android.app.Application;
import android.content.ContentResolver;
import android.content.SharedPreferences;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.FileNotFoundException;
import java.io.InputStreamReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import io.github.libxposed.api.XposedModule;

/** What LsposedModuleTest loads. It hooks the app of ArtAppTest, whose Guest.check then does what a test asks the module for. */
public class Entry extends XposedModule {

    static final List<String> LOG = new ArrayList<>();

    private Class<?> guest;
    private Method add;

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        LOG.add(String.join(" ", "loaded", param.getProcessName(), String.valueOf(param.isSystemServer()), getFrameworkName(), String.valueOf(getApiVersion())));
        System.loadLibrary("hooks"); // before the app has its own
    }

    /** The component factory does not exist yet. */
    @Override
    public void onPackageLoaded(PackageLoadedParam param) {
        LOG.add("package " + param.getPackageName() + " " + param.isFirstPackage());
        try {
            Class<?> factory = Class.forName("com.example.Factory", false, param.getDefaultClassLoader());
            hook(factory.getDeclaredConstructor()).intercept(chain -> {
                LOG.add("factory");
                return chain.proceed();
            });
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        LOG.add(String.join(" ", "ready", param.getApplicationInfo().packageName, param.getAppComponentFactory().getClass().getName(),
                param.getClassLoader().getClass().getName(), String.valueOf(param.getClassLoader().getParent() == param.getDefaultClassLoader())));
        try {
            hookGuest(Class.forName("com.example.Guest", false, param.getClassLoader()));
            hook(Application.class.getDeclaredMethod("onCreate")).intercept(chain -> {
                LOG.add("onCreate " + chain.getThisObject().getClass().getName() + " " + chain.getArgs());
                return chain.proceed();
            });
            hook(Settings.Secure.class.getDeclaredMethod("getString", ContentResolver.class, String.class))
                    .intercept(chain -> chain.getArg(1).equals(Settings.Secure.ANDROID_ID) ? "from the module" : chain.proceed());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    private void hookGuest(Class<?> guest) throws ReflectiveOperationException {
        this.guest = guest;
        Method check = guest.getDeclaredMethod("check", String.class);
        hook(check).setPriority(PRIORITY_HIGHEST).setExceptionMode(ExceptionMode.PASSTHROUGH).intercept(chain -> {
            String text = (String) chain.getArg(0);
            if (text.startsWith("module ")) {
                return answer(text.substring("module ".length()));
            }
            if (text.equals("throw")) {
                throw new IllegalStateException("from the hook");
            }
            return chain.proceed();
        });
        hook(check).intercept(chain -> {
            switch ((String) chain.getArg(0)) {
                case "change":
                    return chain.proceed(new Object[]{"changed"});
                case "twice":
                    return chain.proceed() + " " + chain.proceed(new Object[]{"again"});
                case "fail":
                    throw new IllegalStateException("of the hook itself");
                case "fail late":
                    chain.proceed();
                    throw new IllegalStateException("of the hook itself");
                default:
                    return chain.proceed();
            }
        });
        hook(guest.getDeclaredMethod("fail", String.class)).intercept(chain -> {
            try {
                return chain.proceed();
            } catch (IllegalStateException e) {
                if (e.getMessage().equals("known")) {
                    return "ignored, as the method returns nothing";
                }
                throw e;
            }
        });
        Constructor<?> constructor = guest.getDeclaredConstructor(String.class);
        hook(constructor).intercept(chain -> {
            Object result = chain.proceed(new Object[]{chain.getArg(0) + "!"});
            Field number = guest.getDeclaredField("number");
            number.setAccessible(true);
            number.setLong(chain.getThisObject(), 6);
            LOG.add("constructor " + result);
            return result;
        });
        for (Method method : guest.getDeclaredMethods()) {
            if (method.getName().equals("mix")) {
                hook(method).intercept(chain -> {
                    LOG.add("mix " + Arrays.deepToString(chain.getArgs().toArray()));
                    Object[] args = chain.getArgs().toArray();
                    args[16] = 10; // which widens to a double
                    return (Double) chain.proceed(args) + 1;
                });
            }
        }
        add = guest.getDeclaredMethod("add", int.class, int.class);
        add.setAccessible(true);
        watch(add, "late", PRIORITY_LOWEST);
        watch(add, "early", PRIORITY_HIGHEST);
        replaced = hook(add).setId("sum").intercept(chain -> ((Number) chain.proceed()).intValue() + 1); // a short of the other module
    }

    private HookHandle replaced;

    /** A hook that sees each call and changes nothing. */
    private HookHandle watch(Executable method, String name, int priority) {
        return hook(method).setPriority(priority).intercept(chain -> {
            LOG.add("before " + name + " " + chain.getArgs());
            Object result = chain.proceed();
            LOG.add("after " + name + " " + result);
            return result;
        });
    }

    private String answer(String question) throws Exception {
        if (question.startsWith("native ")) {
            return Hooks.run(question.substring("native ".length()));
        }
        switch (question) {
            case "log":
                String log = String.join("\n", LOG);
                LOG.clear();
                return log;
            case "id": // takes the place of the one with that id
                HookHandle second = hook(add).setId("sum").intercept(chain -> ((Number) chain.proceed()).intValue() + 2);
                replaced.unhook(); // which it is not any more
                String result = second.getId() + " " + add.invoke(null, 2, 4);
                HookHandle third = second.replaceHook(chain -> -((Number) chain.proceed()).intValue());
                result += " " + third.getId() + " " + add.invoke(null, 2, 4) + " " + fail(() -> second.replaceHook(chain -> null));
                third.unhook();
                third.unhook();
                return result + " " + add.invoke(null, 2, 4) + " " + third.getExecutable().getName();
            case "invoke":
                return invoke();
            case "initializer":
                Class<?> type = Class.forName("com.example.Guest$Initialized", false, guest.getClassLoader());
                hookClassInitializer(type).intercept(chain -> {
                    LOG.add("initializer " + chain.getExecutable() + " " + chain.getThisObject() + " " + chain.getArgs());
                    Object nothing = chain.proceed();
                    Field number = type.getDeclaredField("number");
                    number.setAccessible(true);
                    number.setInt(null, number.getInt(null) + 1);
                    return nothing;
                });
                return LOG.contains("initializer") + " " + fail(() -> hookClassInitializer(Named.class));
            case "preferences":
                SharedPreferences preferences = getRemotePreferences("settings");
                preferences.registerOnSharedPreferenceChangeListener((_preferences, _key) -> {});
                return preferences.getString("name", "none") + " " + preferences.getInt("number", 0) + " " + getRemotePreferences("others").getAll();
            case "files":
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(new ParcelFileDescriptor.AutoCloseInputStream(openRemoteFile("a.txt"))))) {
                    return Arrays.toString(listRemoteFiles()) + " " + reader.readLine();
                }
            case "no files":
                try {
                    return Arrays.toString(listRemoteFiles()) + openRemoteFile("a.txt");
                } catch (FileNotFoundException e) {
                    return "none";
                }
            case "deoptimize": // the compiled code of the system has the first method in the second one, and nothing tells so
                hook(LocalDate.class.getMethod("getYear")).intercept(chain -> (Integer) chain.proceed() + 1000);
                LocalDateTime time = LocalDateTime.of(2026, 1, 2, 3, 4);
                String years = time.toLocalDate().getYear() + " " + time.getYear();
                return years + " " + deoptimize(LocalDateTime.class.getMethod("getYear")) + " " + time.getYear();
            case "info":
                return getModuleApplicationInfo().packageName + " " + getModuleApplicationInfo().sourceDir + " " + (getModuleApplicationInfo().uid - Process.myUid());
            case "refused":
                return fail(() -> hook(Runnable.class.getMethod("run")).intercept(Chain::proceed)) + "\n"
                        + fail(() -> hook(Method.class.getMethod("invoke", Object.class, Object[].class)).intercept(Chain::proceed)) + "\n"
                        + fail(() -> Class.forName("de.robv.android.xposed.XposedBridge")) + "\n" + deoptimize(Method.class.getMethod("invoke", Object.class, Object[].class));
            default:
                throw new IllegalArgumentException(question);
        }
    }

    private interface Code {
        void run() throws Exception;
    }

    private static String fail(Code code) {
        try {
            code.run();
            return "nothing thrown";
        } catch (Exception e) {
            return e.getClass().getSimpleName() + ": " + e.getMessage();
        }
    }

    /** Each line has what an invoker returns, and the names of the hooks that ran. */
    private String invoke() throws Exception {
        LOG.clear();
        List<String> lines = new ArrayList<>();
        Method base = Named.class.getDeclaredMethod("describe", int.class), override = Named.Renamed.class.getDeclaredMethod("describe", int.class);
        Constructor<Named> constructor = Named.class.getDeclaredConstructor(String.class);
        Named named = new Named("a"), renamed = new Named.Renamed();
        Invoker<?, Method> all = getInvoker(base), some = getInvoker(base).setType(new Invoker.Type.Chain(10)), none = getInvoker(base).setType(Invoker.Type.ORIGIN);

        lines.add(all.invoke(named, 1) + ", " + none.invoke(renamed, 2) + ", " + all.invokeSpecial(renamed, 3)); // without hooks
        hook(base).setPriority(20).intercept(chain -> "(" + chain.proceed() + ")");
        hook(base).setPriority(10).intercept(chain -> "[" + chain.proceed() + "]");
        hook(override).intercept(chain -> "<" + chain.proceed() + ">");
        lines.add(all.invoke(named, 1) + ", " + all.invoke(renamed, 2) + ", " + all.invokeSpecial(renamed, 3));
        lines.add(some.invoke(named, 1) + ", " + some.invoke(renamed, 2) + ", " + some.invokeSpecial(renamed, 3));
        lines.add(none.invoke(named, 1) + ", " + none.invoke(renamed, 2) + ", " + none.invokeSpecial(renamed, 3));

        hook(constructor).intercept(chain -> chain.proceed(new Object[]{chain.getArg(0) + "+"}));
        CtorInvoker<Named> creator = getInvoker(constructor);
        Named special = creator.newInstanceSpecial(Named.Renamed.class, "b");
        String created = creator.newInstance("a").name + " " + special.name + " " + special.getClass().getSimpleName();
        lines.add(created + " " + creator.setType(Invoker.Type.ORIGIN).newInstance("c").name);

        Method fail = guest.getDeclaredMethod("fail", String.class);
        for (Invoker.Type type : new Invoker.Type[]{Invoker.Type.ORIGIN, Invoker.Type.Chain.FULL}) {
            try {
                lines.add("returned " + getInvoker(fail).setType(type).invoke(null, "known"));
            } catch (InvocationTargetException e) {
                lines.add("thrown " + e.getCause().getMessage());
            }
        }
        return String.join("\n", lines);
    }

}
