# The API of Xposed in the guest

`ArtApp.loadXposedModule` loads these classes, which a module is compiled against and does not have. `build.sh` makes
`src/main/resources/com/github/unidbg/art/xposed.dex` and `libxposed.so` of them, its first lines tell what it needs.

## Where the classes are from

- `java`: [XposedBridge](https://github.com/rovo89/XposedBridge), branch `art`, commit
  `a535c02ed9dfd53683cc0274d9f95bcb6ffb9f79`, which is version 90. Copyright 2013 rovo89, Tungstwenty, Apache License 2.0.
- `java/external`: the classes `ClassUtils` and `MemberUtils` of Apache Commons Lang, with the changes that XposedBridge has
  made to them. They are in `app/src/main/apacheCommonsLang` there. Apache License 2.0.

`NOTICE.txt` is that of XposedBridge.

## What is changed

- `XposedInit` only loads a module: `initZygote`, then `handleLoadPackage` with the values that `ArtApp` has for them. What
  these throw is not caught.
- `XposedBridge` has no code for Zygote and no native methods. A hooked method is a `HookedMethod`, and `invokeOriginalMethod`
  runs the `Method` that it has for the original code.
- `HookedMethod` and `hook.c` are not from there. They are what the native part of Xposed does on a device, which is for Android 8
  at most. The runtime calls a function of JNI for a hooked method. `ArtRuntime.setFunction` makes it a native one, and
  `CompiledCode` takes it out of the compiled code of the system that has it inlined.
- Without the hooks for resources and layouts: `XResources` is there as a type only, `XModuleResources` lacks `fwd`, and
  `XResForwarder`, `DexCreator` and `XC_LayoutInflated` are missing.
- Files are read as they are, without the services for SELinux: `BinderService` and `ZygoteService` are missing.
- Of Apache Commons Lang only what XposedBridge calls.

`stubs` has the hidden classes of Android that the code is compiled against.
