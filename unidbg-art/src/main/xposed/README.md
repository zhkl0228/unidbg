# The APIs of Xposed in the guest

`ArtApp.loadXposedModule` loads these classes, which a module is compiled against and does not have. `build.sh` makes
`src/main/resources/com/github/unidbg/art/xposed.dex` and `libxposed.so` of them, its first lines tell what it needs.

## Where the classes are from

- `java`: [XposedBridge](https://github.com/rovo89/XposedBridge), branch `art`, commit
  `a535c02ed9dfd53683cc0274d9f95bcb6ffb9f79`, which is version 90. Copyright 2013 rovo89, Tungstwenty, Apache License 2.0.
- `java/external`: the classes `ClassUtils` and `MemberUtils` of Apache Commons Lang, with the changes that XposedBridge has
  made to them. They are in `app/src/main/apacheCommonsLang` there. Apache License 2.0.
- `java/io`: the [API of LSPosed](https://github.com/libxposed/api), tag `102.0.0`, commit
  `45e7c5cfe54725b6d828d8b7be65e22ce60c67e4`, as it is there. Apache License 2.0.
- `java/com/github/unidbg`, `hook.c` and `native.c` are not from there. They are what the frameworks have on a device: how a method is hooked,
  and what a module for LSPosed gets.

`NOTICE.txt` is that of XposedBridge.

## What is changed

- `XposedInit` only loads a module: `initZygote`, then `handleLoadPackage` with the values that `ArtApp` has for them. What
  these throw is not caught.
- `XposedBridge` has no code for Zygote and no native methods. A hooked method is a `HookedMethod`, and `invokeOriginalMethod`
  runs the `Method` that it has for the original code.
- Without the hooks for resources and layouts: `XResources` is there as a type only, `XModuleResources` lacks `fwd`, and
  `XResForwarder`, `DexCreator` and `XC_LayoutInflated` are missing.
- `XSharedPreferences` can have a subclass.
- Files are read as they are, without the services for SELinux: `BinderService` and `ZygoteService` are missing.
- Of Apache Commons Lang only what XposedBridge calls.

## How a method is hooked

The runtime calls a function of JNI for a `HookedMethod`. `ArtRuntime.setFunction` makes the method a native one, and `CompiledCode`
takes it out of the compiled code of the system that has it inlined. The function runs the hooks for the API of LSPosed, the one with
the highest priority first, the last of them those for the API of XposedBridge, and the last of these a copy of the method with the
code that it had, which `ArtRuntime.copyMethod` makes.

A module can call `deoptimize` for a method whose compiled code has others inlined that it hooks: `ArtMethod.interpret`.

## How native code is hooked

`AndroidElfLoader.setOpenListener` has the linker call `library_opened` of `native.c` for each library that native code has opened, as
LSPosed hooks `do_dlopen`. It calls `native_init` of those in the list of a module. The functions that this gets use the Dobby of
unidbg, which cannot take a hook back. So `native.c` keeps the instructions that Dobby has changed, as they were and as they are now,
and writes the ones or the others.

`stubs` has the hidden classes of Android that the code is compiled against, and the annotations of the API of LSPosed.
