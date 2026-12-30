# unidbg

Allows you to emulate an Android native library, and an experimental iOS emulation.

This is an educational project to learn more about the ELF/MachO file format and ARM assembly.

Use it at your own risk !

## Features
- [One line](#quick-start) to open an APK, an IPA, a library or a program, and one to call a JNI method, a C function or an Objective-C method.
- Support [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) for [AI-assisted debugging](#mcp-debugger-ai-integration) with Cursor and other AI tools.
- An [agent skill](#harness-skill-ai-integration) that scaffolds a harness and patches the emulated environment.
- [The Java code of an APK](#android-with-the-java-code-of-the-app) with the real ART and classes of Android 16, and a `Context` for it.
- [Scripts and tools of Frida](#frida) work on what is emulated.
- Emulation of the JNI Invocation API so JNI_OnLoad can be called.
- Support JavaVM, JNIEnv.
- Emulation of syscalls instruction.
- Support ARM32 and ARM64.
- The system libraries of Android 4.4 (32-bit), 6.0 (32-bit and 64-bit) and 16 (64-bit).
- The system libraries of iOS 7.1.2 with a newer Objective-C runtime and Swift, or the real ones of iOS 7.1.2, 8.4.1, 9.3.5, 10.3.3, 11.4.1, 12.5.8, 13.7, 14.8, 15.8.8, 16.7.16, 17.7, 18.7.13, 26.6.2 or 27.3.1, which `setFirmware(Firmware.IOS_12_5_8)` downloads from Apple once ([more](.claude/skills/unidbg-harness/ios.md)).
- Programs and apps of macOS with the libraries of the [Mac that this runs on](#macos), or with those of iOS on any system.
- Inline hook, thanks to [Dobby](https://github.com/jmpews/Dobby).
- Android import hook, thanks to [xHook](https://github.com/iqiyi/xHook).
- iOS [fishhook](https://github.com/facebook/fishhook) and substrate and [whale](https://github.com/asLody/whale) hook.
- The default [unicorn2](https://github.com/unicorn-engine/unicorn) backend supports simple console debugger, [remote debugging](#remote-debuggers) with gdb, lldb and IDA Pro, instruction trace, memory read/write trace.
- Support iOS objc and swift runtime.
- Support [dynarmic](https://github.com/zhkl0228/yuzu-dynarmic) fast backend, with instruction and memory traces and single step.
- Support Apple M1 hypervisor, the fastest ARM64 backend.
- Support Linux KVM backend on arm64 Linux, such as Raspberry Pi 4, without a kernel module or a patched kernel; 32-bit code needs a CPU that runs AArch32 at EL0.
- Memory leak detection for emulated native code with guest backtrace and host stack trace.
- Export ARM64 instruction traces as [KernelTrace](https://github.com/SoyBeanMilkx/KernelTrace) `.ktr` files for its Cortex analyzer.

## Quick Start

A harness that was written for 0.9.9 mostly works as it is: [UPGRADING.md](UPGRADING.md) tells what has changed.

`AndroidApp` and `DarwinApp` open a file and find out what it needs: 32-bit or 64-bit, the system libraries, the name of the process and its user, its file system below `~/.unidbg/rootfs`, threads. What unidbg keeps for all harnesses is in `~/.unidbg`, or in the directory that `-Dunidbg.home=DIRECTORY` names.

### Android

```java
AndroidApp app = AndroidApp.open("app.apk"); // or a .so file, a program, a directory with what was in an APK
app.setVerbose(true);                        // logs JNI calls and file opens
app.loadLibrary("sign");                     // libsign.so of the APK, and its JNI_OnLoad

// a native method, by the class and the signature that Java has for it
String sign = app.callJni("com/example/Sign", "sign(Ljava/lang/String;I)Ljava/lang/String;", "hello", 1);

// a C function by its name, or by its offset in the library; it stores its result to a buffer
int version = app.call("sign_version").intValue();
byte[] out = new byte[32];
app.call(0x1234, "hello", 5, out);

app.close();
```

A `.so` file is loaded with `app.load()`. A program is run with `app.run("arg", ...)`, which returns its exit status.

What the native code asks of Java is answered as far as it follows from the APK and the system libraries: strings, collections, digests, ciphers and other classes of Java, the `Context` of the app, its signature, files, assets and resources, `Build`. A call that only the app or a phone has the answer for throws an `UnsupportedOperationException` with its signature. Give the answer in an `AbstractJni` of your own:

```java
app.setJni(new AbstractJni() {
    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if ("com/example/Config->getKey()Ljava/lang/String;".equals(signature)) {
            return new StringObject(vm, "key");
        }
        return super.callStaticObjectMethodV(vm, dvmClass, signature, vaList);
    }
});
```

### Android, with the Java code of the app

`ArtApp` of the module `unidbg-art` runs the dex files of an APK as well, with the real runtime (ART) and classes of Android 16. Native methods find the classes of the app and of Java, with nothing to answer in a `Jni`:

```java
ArtApp app = ArtApp.open("app.apk"); // or a JAR or a DEX file

// a static method; or an object, its methods and its fields
String sign = app.callStatic("com/example/Sign", "sign(Ljava/lang/String;)Ljava/lang/String;", "hello");
ArtObject signer = app.findClass("com/example/Signer").newObject("(I)V", 1);
byte[] out = signer.call("sign([B)[B", new byte[]{1, 2});
String key = signer.getField("key:Ljava/lang/String;");

// code of the host in place of a method of the app or of the system
app.replace("com/example/Device", "getId()Ljava/lang/String;", call -> "0123456789abcdef");
app.replace("com/example/Sign", "digest([B)[B", call -> {
    byte[] digest = call.callOriginal(call.getArgs());
    System.out.println(Arrays.toString(digest));
    return digest;
});

app.close();
```

What the code throws, the guest gets, and the other way round an exception of the guest is an `ArtException` here.

`getContext()` starts the process of the app as Android does. Files, preferences, resources, assets, what the package manager tells of the app and the features of a phone are there. The rest that an app asks the system, which is other processes on a device, is for the harness to answer. A call that nobody answers is in the log, with the names to use here:

```java
app.setSetting("secure", "android_id", "3f1c0a5e7b2d4968");
app.answer("com/android/internal/telephony/ITelephony", "getNetworkCountryIsoForPhone(I)Ljava/lang/String;", call -> "de");

ArtObject context = app.getContext();
app.callStatic("com/example/Sdk", "init(Landroid/content/Context;)V", context);

// or the start of the app itself: the class that the manifest names, its content providers, where many libraries initialize themselves
ArtObject application = app.getApplication();
app.startProviders(); // or only some of them, by their class names
application.call("onCreate()V");

// code of the host for an interface of the app
ArtObject listener = app.implement("com/example/Listener", call -> {
    System.out.println(call.getMethod() + Arrays.toString(call.getArgs()));
    return null;
});

app.runMessages(1, TimeUnit.SECONDS); // what the app posts to its main thread, with a Handler for example
```

A module for Xposed is loaded before the start of the app, and hooks it as on a device. It can have the API of LSPosed (`io.github.libxposed.api` 102) or that of XposedBridge 90 (`de.robv.android.xposed`), of which the hooks of resources are missing:

```java
app.loadXposedModule(new File("module.apk"));
ArtObject application = app.getApplication();
```

What the app of a module gives it on a device, `getRemotePreferences` and `openRemoteFile` read from the root directory of the emulator: `data/adb/xposed/<package of the module>/shared_prefs/<group>.xml` and `files/<name>`. The libraries in its `native_init.list` get the functions of LSPosed to hook native code.

The guest cannot call code of the host with the backend kvm, so replaced methods, interfaces, a `Context` and modules need another one.

The first use downloads 444 MB of the system image of the Android SDK from Google, whose license terms apply to it, and keeps 741 MB in `~/.unidbg/firmware`. Only 64-bit code runs, and there are no activities; [TODO.md](TODO.md) has what is missing.

### iOS

```java
DarwinApp app = DarwinApp.open("Example.ipa"); // or a dylib, the binary of a framework, a program
app.setSystemVersion("16.6");                  // what the system says it is, 7.1.2 by default
app.load();                                    // with its +load methods and initializers
app.run();                                     // main(), which creates the app delegate

// a class method, then a method of the object that it returns
ObjcObject signer = app.callObjc("Signer", "sharedInstance");
String sign = signer.invoke("sign:times:", "hello", 1);

// a C function by its name, or by its offset in the binary
int version = app.call("sign_version").intValue();
byte[] out = new byte[32];
app.call(0x1234, "hello", 5, out);

app.close();
```

`DarwinApp` runs 64-bit code only.

### macOS

An app of macOS opens as an IPA does. On a Mac with Apple silicon and macOS 26 or later it runs with the libraries of that system, and so does a program or a dylib after `setHostSystem()`:

```java
DarwinApp app = DarwinApp.builder(new File("/Applications/Example.app"))   // or its .dmg; for a program or a dylib add setHostSystem()
        .addBackendFactory(new HypervisorFactory(false))
        .open();
app.load();
String sign = app.callObjc("Signer", "sign:", "hello");
int status = app.run("--version");                                         // main()
```

No system files have to be downloaded or copied, and what the program writes stays in the root directory of unidbg. Foundation, Swift, Security, the network and drawing work; there are no windows. [TODO.md](TODO.md#programs-of-macos) has what is missing.

On Linux, Windows and any other Mac the app has the libraries of iOS, those of unidbg or of `setFirmware`. That is enough for code that needs Foundation, the runtimes of Objective-C and Swift and the C library, but AppKit is only a stub there. The app sees itself in `/Applications`. `setHostSystem()` changes nothing there, and `setHostSystem(false)` has it so on every Mac too, for a program that is to do the same on a server.

### Calls

- Arguments are values of Java: numbers with the type that they have in C or Java, `String`, `byte[]`, `null`, pointers and the objects of unidbg. JNI and Objective-C methods declare what a `String` or a `byte[]` is for them; for a C function it is a C string and a buffer. What the native code stores to an array is in the array afterwards.
- `callJni`, `callObjc` and `invoke` return what the method declares: a number, a `boolean`, a `String`, a `byte[]`, or an object of unidbg. A C function declares nothing here, so `call` returns a `CallResult`, to be asked for `intValue()`, `longValue()`, `doubleValue()`, `getString()`, `getBytes(length)` or `getPointer()`.
- A call that fails throws, with the reason as the cause. An exception of Java that the native code throws is a `JniException`.
- C functions with a variable number of arguments, such as `printf`, and structures that are passed by value are not supported.

### Frida

A script of [Frida](https://frida.re) runs in the emulated process, for 64-bit Android code with the default libraries of Android 16, for iOS, and for macOS with the libraries of the Mac:

```java
try (AndroidApp app = AndroidApp.open("app.apk")) {
    app.loadFrida(new File("hook.js"));     // before the library, so that its initializers can be hooked
    app.load();
    app.callJni("com/example/Native", "sign(Ljava/lang/String;)Ljava/lang/String;", "input");
}
```

```js
Process.attachModuleObserver({
  onAdded(module) {
    if (module.name === "libfoo.so") {
      Interceptor.attach(module.base.add(0x1234), { onEnter(args) { console.log(args[0].readUtf8String()); } });
    }
  }
});
```

Methods of Objective-C are hooked in a `DarwinApp` as on a device, with `ObjC.classes.Foo["- bar:"].implementation` and `ObjC.implement`. Methods of Java are hooked in an [`ArtApp`](#android-with-the-java-code-of-the-app), whose classes are real. An `AndroidApp` emulates JNI without them, so `Java.available` is `false` there. `console.log` goes to the console.

```java
ArtApp app = ArtApp.open("app.apk");     // or a JAR or a DEX file
app.loadFrida(new File("java.js"));      // before the code of the app, its application and its content providers
app.callStatic("com/example/Sign", "sign(Ljava/lang/String;)Ljava/lang/String;", "hello");
```

```js
Java.perform(() => {
  Java.use("com.example.Sign").sign.implementation = function (text) {
    const result = this.sign(text);
    console.log(text, result);
    return result;
  };
});
```

What `Java.scheduleOnMainThread` is given runs with `app.runMessages`. `Java` needs Frida 17 here, as version 16 does not know the runtime of Android 16.

`setHardwareBreakpoint` and `setHardwareWatchpoint` of a thread work as on a device, and leave the code as it is. On hypervisor and KVM they take those of the CPU, which are few: a watchpoint for reads and writes takes two of the 4.

Nothing of Frida has to be installed: its gadget, and the bridges for `ObjC`, `Java` and `Swift` when a script uses them, are downloaded to `~/.unidbg/frida`. That is the latest version, which is looked for once a day. Another one is set before:

```java
app.setFridaVersion(FridaVersion.V17_32_3);     // one that was tested; V16_7_19 is for scripts with functions that Frida 17 took away
app.setFridaVersion("17.0.7");                  // or any other
app.setFridaGadget(new File("libgadget.so"));   // or a gadget that is there already
```

The tools of Frida connect to the process with `app.listenFrida(27042)` in place of `loadFrida`, which waits for one of them:

```bash
frida -H 127.0.0.1:27042 -f re.frida.Gadget -l hook.js  # Java goes on once the script has run, so with its hooks in place
frida -H 127.0.0.1:27042 Gadget                         # Java goes on at once
```

The emulated process only runs during a call of Java, so a tool gets no answer in between. `app.serveFrida()` lets the process answer until the tool disconnects, for a session at the prompt or the `rpc.exports` of a script.

The tools need the same major version as the gadget. They have no way to wait for a library whose classes a script uses at once: call `app.load()` before `listenFrida` for that. A DEX or JAR file has no application, for which `Java.perform` waits: with a tool begin with `Java.performNow` there, and set `Java.classFactory.loader`. `loadFrida` does that itself.

With the libraries of a firmware, everything works from iOS 14.8 on. With those of iOS 9.3.5 to 13.7 hooks work, but `Process.enumerateThreads` and what else lists the threads ends the process or hangs: Frida does not know those systems completely.

### Options

What is found out can be given as well, and a faster [backend](#trace-limits-by-backend) added:

```java
AndroidApp app = AndroidApp.builder(new File("app.apk"))
        .setSdk(23)                                 // the system libraries of Android 6.0, by default those of Android 16 for 64-bit code
        .set64Bit(true)
        .setProcessName("com.example.app:remote")
        .setRootDir(new File("target/rootfs/example"))
        .setSyscallHandler(MySyscallHandler::new)   // a subclass of ARM64SyscallHandler
        .addBackendFactory(new DynarmicFactory(true))
        .open();
```

`app.getEmulator()` has all the rest: hooks, traces, the debugger, memory. The classes that `AndroidApp` and `DarwinApp` put together, `AndroidEmulatorBuilder`, `DarwinEmulatorBuilder` and `IpaLoader64` among them, can be used by themselves, as before.

## Harness Skill (AI Integration)

The repository ships an agent skill, [unidbg-harness](.claude/skills/unidbg-harness/SKILL.md), that teaches an AI coding agent the usual unidbg workflow:

1. **Scaffold** a harness that builds the emulator, loads the target and calls one function with a real input: a JNI method, an exported symbol, an internal function at an offset, or an ObjC method.
2. **Patch the environment**: run, read the first failure, supply the one thing it asks for (a JNI method, a file, a system property, a library function, a syscall, an ObjC message) with a value taken from the real device, and run again, until the output equals the device's output for the same input.

The platform details are in [android.md](.claude/skills/unidbg-harness/android.md) for Android `.so` files and [ios.md](.claude/skills/unidbg-harness/ios.md) for iOS Mach-O executables, dylibs and IPAs, each with the Frida snippets that capture the values on the device.

Claude Code picks the skill up when started in a clone of this repository: ask in plain words, or invoke it by name:

```
/unidbg-harness Call Java_com_example_Sign_sign in libsign.so of app.apk with "hello"; the device returns "3f2a9c...".
```

Give it a reference sample, a real input and the output the device produced for it: that is the acceptance test of the harness. Other agents can be pointed at the same files, which are plain Markdown.

## Memory Leak Detection

Track guest-side memory allocations (mmap/munmap/brk) to detect leaks in emulated native code. Use `try-with-resources` — tracking starts on creation, and the leak report is printed automatically on close.

```java
try (MemoryTracker tracker = emulator.traceMemoryLeaks()) {
    app.call("targetFunction", arg1, arg2);
}
```

Each leaked block includes guest ARM backtrace (module+offset+symbol) and host Java stack trace. Sample output:

```
=== Memory Leak Report ===
Tracking duration: 42ms
Total allocations: 5
Total deallocations: 3
Leaked blocks: 2
Total leaked size: 32768 bytes (32.0 KB)

--- Leak #1 ---
Address: 0x40001000, Size: 16384 (16.0 KB), Perms: rw-
Guest Backtrace:
  #0 0x40123456 libexample.so+0x3456 (malloc+0x12)
  #1 0x40124000 libexample.so+0x4000 (doSomething+0x48)
Host Stack Trace:
  com.github.unidbg.linux.AndroidElfLoader.mmap2(AndroidElfLoader.java:785)
  ...
```

You can also access the report programmatically before close:

```java
try (MemoryTracker tracker = emulator.traceMemoryLeaks()) {
    app.call("targetFunction", arg1, arg2);
    List<AllocationRecord> leaks = tracker.getLeaks();
    assert leaks.isEmpty() : "Memory leak detected!";
}
```

## Trace Limits by Backend

Instruction traces (`traceCode`, `traceKtr`) and memory traces (`traceRead`, `traceWrite`) depend on the backend's hooks:

| Backend | Instruction trace | Memory trace |
|---|---|---|
| unicorn2 (default) | Every instruction after the trace starts. Started inside a breakpoint callback, it begins with the breakpoint's instruction; inside a code or memory hook callback, with the next one; inside a block hook callback, with the first of that block. | Every access after the trace starts. |
| hypervisor | Single-steps the traced range. A code hook that only reads registers, a `ReplayableCodeHook` like the one `traceKtr` adds, costs about 0.1 µs per instruction: the guest records each step itself and the hook is called afterwards, a batch at a time. Any other code hook, `traceCode` included, takes a VM exit per instruction, about 1.4 µs, some 13 times what a unicorn2 hook costs. Code outside the range runs at full speed. One instruction trace or code hook of a range at a time; a code hook for a single instruction takes one of the hardware breakpoints instead while one is free, so there can be several, and nothing is stepped for them. While code outside the range runs, a callback into the first or last page of the range is missed when the range covers that page only partly. | Each range takes one of the few hardware watchpoints and must lie in one aligned block of at most 2 GB, so the whole address space cannot be traced. While every read / write hook only looks, as `traceRead` and `traceWrite` without a listener and any `ReplayableReadHook` or `ReplayableWriteHook` do, the guest records the loads and stores of general registers itself and the hooks are called afterwards, a batch at a time, which costs about what unicorn2 does. Otherwise, and for SIMD and FP and exclusive accesses, each access takes two VM exits, about 2 µs, some 7 times what a unicorn2 hook costs. Without a code hook, a store-exclusive to an address watched for writes but not reads cannot see the load-exclusive or CLREX before it: it succeeds as if the load-exclusive had just run, where after a CLREX, or with no load-exclusive, unicorn2's fails. |
| dynarmic | Steps the traced range an instruction at a time, the hooks called before each, as unicorn2 calls them: a Thumb instruction an IT block skips is not seen. Code outside the range runs at full speed. A code hook costs about 0.16 µs per instruction, against about 0.09 µs on unicorn2, most of it the call into Java. A `ReplayableCodeHook`, like the one `traceKtr` adds, costs about 0.05 µs: the native code records the steps and the hook is called afterwards, a batch at a time. `traceCode` costs what it does on unicorn2, nearly all of it disassembling and printing. | Every access after the trace starts, as unicorn2 reports it: a read hook sees a read before it reads, a write hook a write before it writes, with the same sizes and values. While every read / write hook only looks, as `traceRead` and `traceWrite` without a listener and any `ReplayableReadHook` or `ReplayableWriteHook` do, the native code records the accesses and the hooks are called afterwards, a batch at a time; otherwise each access calls into Java, about 0.25 µs, a little less than a unicorn2 hook costs. While any read / write hook is added, all code takes about a third longer: each register an instruction writes is stored before the next memory access, for the hooks to see. Without one, an access to unmapped memory, or one the permissions of its page do not allow, stops the run with its pc, address and size, but a register written before it in its block and again after it shows its older value. |
| kvm | Steps the traced range an instruction at a time with the CPU's software step, the hooks called before each, as unicorn2 calls them: a Thumb instruction an IT block skips is not seen. Code outside the range runs at full speed. A `ReplayableCodeHook`, like the one `traceKtr` adds, costs about what a unicorn2 hook does: the guest records each step itself and the hook is called afterwards, a batch at a time. Any other code hook, `traceCode` included, takes a VM exit per instruction, about 16 µs on a Raspberry Pi 4, some 9 times what a unicorn2 hook costs there; the guest saves the registers at the exit, so reading them from the hook costs little. | Each range takes one of the hardware watchpoints, 4 on the Raspberry Pi 4, and must lie in one aligned block of at most 2 GB. While every read / write hook only looks, as `traceRead` and `traceWrite` without a listener and any `ReplayableReadHook` or `ReplayableWriteHook` do, the guest records the loads and stores of general registers itself and the hooks are called afterwards, a batch at a time, which costs about what unicorn2 does. Otherwise, and for SIMD and FP and exclusive accesses, each instruction takes a VM exit, about 22 µs on a Raspberry Pi 4, some 11 times what a unicorn2 hook costs there. A load or store of a form not decoded yet throws `UnsupportedOperationException` with its instruction. The same store-exclusive limit as hypervisor. |

On the same Mac, a KTR trace of 560,000 instructions of Telegram's aes and pbkdf2 takes 0.07 s on dynarmic, 0.09 s on hypervisor and 0.23 s on unicorn2. A `traceRead` of 300,000 stack reads in pbkdf2 takes 0.32 s on dynarmic, 0.40 s on hypervisor and 0.42 s on unicorn2, most of it printing; with a listener, 0.40 s on dynarmic and 1.25 s on hypervisor. `traceCode` takes a VM exit per instruction on hypervisor, so when most of the run is traced with it, trace on unicorn2 or dynarmic. On a Raspberry Pi 4, a KTR trace of 21,000 instructions of the same aes takes 0.11 s on kvm and 0.10 s on unicorn2; `traceCode` there takes a VM exit per instruction on kvm too.

## Breakpoints by Backend

A breakpoint stays until it is removed and its callback is called at every hit. hypervisor sets breakpoints in the few hardware breakpoint registers, which it shares with the code hooks for a single instruction, and throws `UnsupportedOperationException` past them. dynarmic and kvm write a `BRK` (`BKPT` in 32-bit code) over the instruction, which the guest's own reads of its code see until the breakpoint is removed; reads from Java, the debuggers' included, see the instruction.

Every backend calls the code hooks and the debugger in the order they were added, as unicorn2 does. At a breakpoint, a code hook added before `emulator.attach()` sees the instruction before the breakpoint's callback, and one added after sees it after, even when the callback has moved the pc; a code hook the callback adds sees it too. A callback that writes the pc goes on there, and the instruction at the breakpoint does not run. A callback that throws ends the run, and the breakpoint stays.

## Unsupported Instructions

An instruction the backend cannot run ends the emulation with an exception that gives its address and encoding, such as `Dynarmic cannot decode the instruction at pc=0x12000000: 2518e3e0`; where the backend reports it as an exception, the debugger opens on it first. On unicorn2 and dynarmic, pointer authentication runs as with no key enabled: `PACIA`, `AUTIA`, `XPACI` and the like leave the register as it is, and `RETAA`, `BRAA` and `LDRAA` use the address unchanged. `PACGA` computes the PAC of the ARM pseudocode, QARMA, under a zero key.

## Remote Debuggers

`emulator.attach(type)` starts a debugger server on the default port of its client. The target stops at the first instruction it runs after the attach and waits there for the client, which then drives breakpoints, stepping, registers and memory.

| `DebuggerType` | Client | Port | Connect with |
|---|---|---|---|
| `GDB_SERVER` | gdb | 1234 | `target remote :1234` |
| `LLDB_SERVER` | lldb | 1234 | `gdb-remote 1234` |
| `ANDROID_SERVER_V9_5` | IDA Pro 9.5 | 23946 | Remote ARM Linux/Android debugger, then attach to the process it lists |
| `ANDROID_SERVER_V9_1` | IDA Pro 9.1 to 9.4 | 23946 | the same |

```java
emulator.attach(DebuggerType.LLDB_SERVER);
app.call("sign", arg1, arg2); // stops at its first instruction for the client
```

- lldb reads the symbols of a module only from a file: the server writes each module to a directory of the system's temporary directory and lists it there.
- IDA rebases a database to the module whose file name it has, so open the library under its own name (`libc.so`, not `libc64.so`). Breakpoints are software ones, and only the integer registers can be written. Terminating the process from IDA exits the JVM with code 9 once the session ends.

## KernelTrace Export

`emulator.traceKtr(module, file)` records every instruction executed in the module's executable segments to a [KernelTrace](https://github.com/SoyBeanMilkx/KernelTrace) `.ktr` file. Its Cortex CLI and GUI open the file for call trees, control flow, memory and taint analysis. ARM64 only; [Trace Limits by Backend](#trace-limits-by-backend) lists what each backend misses.

```java
TraceHook trace = emulator.traceKtr(module, new File("target/sign.ktr"));
app.call("sign", arg1, arg2);
trace.stopTrace(); // writes the trailer and closes the file
```

Each call is one invocation, and each emulated thread keeps its own tid. Callbacks that code outside the module makes into it are recorded too, where ktrace skips them. Q/V registers and memory snapshots are not recorded yet.

## Worker Pool

A thread-safe object pool for reusing emulator instances across multiple threads, avoiding the overhead of repeated initialization.

- **Lazy initialization** — Workers are created on-demand only when the pool is empty, not upfront.
- **Max limit** — Total alive workers (borrowed + idle) never exceeds the configured maximum.
- **Idle cleanup** — Workers idle for longer than the timeout (default 10 minutes) are automatically destroyed by the management thread.
- **Min idle** — A minimum number of workers (default 1) is always kept alive, even when idle.

### 1. Implement a Worker

```java
public class MyWorker implements Worker {
    private final AndroidApp app;

    public MyWorker() {
        app = AndroidApp.open("app.apk");
        app.loadLibrary("encrypt");
    }

    @Override
    public void destroy() {
        app.close();
    }

    public byte[] doWork(byte[] input) {
        return app.callJni("com/example/Encrypt", "encrypt([B)[B", input);
    }
}
```

### 2. Create Pool, Borrow, and Close

```java
// Create a worker pool (max = CPU cores, lazy-initialized)
WorkerPool pool = WorkerPoolFactory.create(MyWorker::new);
// Or specify max workers explicitly
// WorkerPool pool = WorkerPoolFactory.create(MyWorker::new, 4);

// Optional: customize idle timeout (default 10 minutes, minimum 1 minute)
pool.setIdleTimeout(30); // idle workers destroyed after 30 minutes
// Optional: customize minimum kept-alive workers (default 1, minimum 1)
pool.setMinIdle(2); // always keep at least 2 workers alive
// Optional: pre-create workers eagerly (default 0, fully lazy)
pool.setInitialSize(4); // eagerly create 4 workers on startup

// Concurrent invocation from multiple threads
ExecutorService executor = Executors.newFixedThreadPool(100);
for (int i = 0; i < 100; i++) {
    executor.submit(() -> {
        try (WorkerLoan<MyWorker> loan = pool.borrow(1, TimeUnit.MINUTES)) {
            if (loan != null) {
                byte[] result = loan.get().doWork(input);
            }
        } // worker is automatically returned to the pool
    });
}

executor.shutdown();
executor.awaitTermination(10, TimeUnit.MINUTES);
pool.close(); // destroy all workers and release resources
```

> See [TTEncryptWorker.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/com/bytedance/frameworks/core/encrypt/TTEncryptWorker.java) for a complete example.

## MCP Debugger (AI Integration)

unidbg supports [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) for AI-assisted debugging. When the debugger is active, type `mcp` in the console to start an MCP server that AI tools (e.g. Cursor) can connect to.

### Quick Start

unidbg MCP has two operating modes:

**Mode 1: Breakpoint Debug** — Attach the debugger and run your code. When a breakpoint is hit, `Breaker.debug()` pauses the emulator — type `mcp` in the console to start MCP server and let AI assist with analysis. All debugging tools are available (registers, memory, disassembly, stepping, tracing, etc). After resuming, if another breakpoint is hit the debugger pauses again. Once execution completes without hitting a breakpoint, the process exits and MCP shuts down.

```java
Debugger debugger = emulator.attach();
debugger.addBreakPoint(address);
// run your emulation logic — debugger pauses when breakpoint is hit
```

**Mode 2: Custom Tools (Repeatable)** — Use `McpToolkit` to register custom tools and let AI re-run target functions with different parameters. The native library is loaded once; after each execution the process stays alive and MCP remains active for the next run.

```java
McpToolkit toolkit = new McpToolkit();
toolkit.addTool(new McpTool() {
    @Override public String name() { return "encrypt"; }
    @Override public String description() { return "Run encryption"; }
    @Override public String[] paramNames() { return new String[]{"input"}; }
    @Override public void execute(String[] params) {
        String input = params.length > 0 ? params[0] : "default";
        // call encryption with input
    }
});
toolkit.run(emulator.attach());
```

When the debugger breaks, type `mcp` (or `mcp 9239` to specify port) in the console. The server speaks Streamable HTTP at `/mcp`; add it to the MCP settings of Cursor and other clients:

```json
{
  "mcpServers": {
    "unidbg-mcp-server": {
      "url": "http://localhost:9239/mcp"
    }
  }
}
```

For Claude Code: `claude mcp add --transport http unidbg-mcp-server http://localhost:9239/mcp`. Clients of the older HTTP+SSE transport connect to `http://localhost:9239/sse`.

Execution tools (`continue_execution`, the step tools, custom tools) wait for the stop they lead to and return it: a `breakpoint_hit`, or a `tool_completed` when a tool that a breakpoint paused finishes later. After 20 seconds they return "still running", and `poll_events` waits for the stop.

### Available MCP Tools

**Status & Info**

| Tool | Description |
|------|-------------|
| `check_connection` | Emulator status: Family, architecture, backend capabilities, isRunning, loaded modules |
| `list_modules` / `get_module_info` | List loaded modules, get detail including exported symbol count and dependencies |
| `list_exports` | List exported/dynamic symbols of a module with optional filter and C++ demangling |
| `find_symbol` | Find symbol by name or find nearest symbol at address |
| `get_threads` | List all threads/tasks in the emulator |

**Registers & Disassembly**

| Tool | Description |
|------|-------------|
| `get_registers` / `get_register` / `set_register` | Read/write CPU registers |
| `disassemble` | Disassemble instructions at address (branch targets auto-annotated with symbol names) |
| `assemble` | Assemble instruction text to machine code |
| `get_callstack` | Get current call stack (backtrace) |

**Memory**

| Tool | Description |
|------|-------------|
| `read_memory` / `write_memory` | Read/write raw memory bytes |
| `read_string` / `read_std_string` | Read C string or C++ std::string (with SSO detection) |
| `read_pointer` | Read pointer chain with symbol resolution |
| `read_typed` | Read memory as typed values (int8–int64, float, double, pointer) |
| `search_memory` | Search memory for byte patterns with scope/permission filters |
| `list_memory_map` | List all memory mappings with permissions |
| `allocate_memory` / `free_memory` / `list_allocations` | Allocate (malloc/mmap) with optional initial data, free, and track memory blocks |
| `patch` | Write assembled instructions to memory |

**Breakpoints & Execution**

| Tool | Description |
|------|-------------|
| `add_breakpoint` / `add_breakpoint_by_symbol` / `add_breakpoint_by_offset` | Add breakpoints by address, symbol, or module+offset |
| `remove_breakpoint` / `list_breakpoints` | Remove or list breakpoints (with disassembly) |
| `continue_execution` | Resume execution, and return the stop it comes to |
| `step_over` / `step_into` / `step_out` | Step over, into (N instructions), or out of function, and return the stop |
| `next_block` | Break at next basic block (Unicorn only) |
| `step_until_mnemonic` | Break at next instruction matching mnemonic, e.g. `bl`, `ret` (Unicorn and Dynarmic only) |
| `poll_events` | Poll for trace events, and for the stop after a tool returned "still running" |

**Tracing**

| Tool | Description |
|------|-------------|
| `trace_code` | Trace instructions with register read/write values (regs_read, prev_write), until the next stop |
| `trace_read` / `trace_write` | Trace memory reads/writes in address range, until the next stop |

**Function Calls**

| Tool | Description |
|------|-------------|
| `call_function` | Call native function by address with typed arguments (hex, string, bytes, null). Returns value with symbol resolution and memory preview |
| `call_symbol` | Call exported function by module + symbol name, e.g. `libc.so` + `malloc` |

**iOS Only** (available when Family=iOS)

| Tool | Description |
|------|-------------|
| `inspect_objc_msg` | Inspect objc_msgSend call: show receiver class name and selector, e.g. `-[NSString length]` |
| `get_objc_class_name` | Get ObjC class name of an object at a given address (pure memory parsing, no state change) |
| `dump_objc_class` | Dump ObjC class definition (properties, methods, protocols, ivars) |
| `dump_gpb_protobuf` | Dump GPB protobuf message schema as .proto format (64-bit only) |

### Custom MCP Tools

Use `McpToolkit` to register custom tools, each implementing the `McpTool` interface. This replaces manual if-else dispatch with clean, self-contained tool classes. By this point the native library is fully loaded (JNI_OnLoad / entry point already executed), so the code inside each tool's `execute()` is the target function logic to analyze. AI can set breakpoints and traces before triggering a custom tool, then inspect execution results across different inputs without restarting the process.

**Android Example** — See [Utilities64.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/org/telegram/messenger/Utilities64.java) for an Android JNI example with custom MCP tools:

```java
AndroidApp app = AndroidApp.open("libtmessages.29.so");
app.load();
String utilities = "org/telegram/messenger/Utilities";

McpToolkit toolkit = new McpToolkit();
toolkit.addTool(new McpTool() {
    @Override public String name() { return "aesCbc"; }
    @Override public String description() { return "Run AES-CBC encryption on input data"; }
    @Override public String[] paramNames() { return new String[]{"input"}; }
    @Override public void execute(String[] params) {
        byte[] data = Arrays.copyOf(params.length > 0 ? params[0].getBytes() : new byte[0], 16);
        app.callJni(utilities, "aesCbcEncryptionByteArray([B[B[BIIII)V", data, new byte[32], new byte[16], 0, data.length, 0, 1);
        System.out.println(Hex.encodeHexString(data));
    }
});
toolkit.addTool(new McpTool() {
    @Override public String name() { return "pbkdf2"; }
    @Override public String description() { return "Run PBKDF2 key derivation"; }
    @Override public String[] paramNames() { return new String[]{"password", "iterations"}; }
    @Override public void execute(String[] params) {
        String password = params.length > 0 ? params[0] : "123456";
        int iterations = params.length > 1 ? Integer.parseInt(params[1]) : 100000;
        byte[] key = new byte[64];
        app.callJni(utilities, "pbkdf2([B[B[BI)V", password.getBytes(), new byte[8], key, iterations);
        System.out.println(Hex.encodeHexString(key));
    }
});
toolkit.run(app.getEmulator().attach());
```

**iOS Example** — See [IpaLoaderTest.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-ios/src/test/java/com/github/unidbg/ios/IpaLoaderTest.java) for an iOS IPA loading example with custom MCP tools:

```java
DarwinApp app = DarwinApp.open("TelegramMessenger-5.11.ipa");
Module module = app.load();
app.run();
Emulator<?> emulator = app.getEmulator();

McpToolkit toolkit = new McpToolkit();
toolkit.addTool(new McpTool() {
    @Override public String name() { return "dumpClass"; }
    @Override public String description() { return "Dump an ObjC class definition by name"; }
    @Override public String[] paramNames() { return new String[]{"className"}; }
    @Override public void execute(String[] params) {
        String className = params.length > 0 ? params[0] : "AppDelegate";
        IClassDumper classDumper = ClassDumper.getInstance(emulator);
        System.out.println("dumpClass(" + className + "):\n" + classDumper.dumpClass(className));
    }
});
toolkit.addTool(new McpTool() {
    @Override public String name() { return "readVersion"; }
    @Override public String description() { return "Read the TelegramCoreVersionString from the executable"; }
    @Override public void execute(String[] params) {
        Symbol sym = module.findSymbolByName("_TelegramCoreVersionString");
        if (sym != null) {
            Pointer pointer = UnidbgPointer.pointer(emulator, sym.getAddress());
            if (pointer != null) {
                System.out.println("_TelegramCoreVersionString=" + pointer.getString(0));
            }
        }
    }
});
toolkit.run(emulator.attach());
```

Once the MCP server is started, AI can call these tools via MCP to run emulations with custom parameters, set breakpoints, trace execution, and inspect results — all without restarting the process.

> **Low-level API**: You can also use `Debugger.addMcpTool()` + `Debugger.run(DebugRunnable)` directly for full control. `McpToolkit` is a higher-level wrapper that eliminates if-else dispatch.

## Examples

Simple tests under src/test directory:
- [TTEncrypt.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/com/bytedance/frameworks/core/encrypt/TTEncrypt.java)
![](assets/TTEncrypt.gif)
***
- [JniDispatch32.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/com/sun/jna/JniDispatch32.java)  
![](assets/JniDispatch32.gif)
***
- [JniDispatch64.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/com/sun/jna/JniDispatch64.java)  
![](assets/JniDispatch64.gif)
***
- [Utilities32.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/org/telegram/messenger/Utilities32.java)  
![](assets/Utilities32.gif)
***
- [Utilities64.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/org/telegram/messenger/Utilities64.java)  
![](assets/Utilities64.gif)

More tests:
- [QDReaderJni.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/com/github/unidbg/android/QDReaderJni.java)
- [SignUtil.java](https://github.com/zhkl0228/unidbg/blob/master/unidbg-android/src/test/java/com/anjuke/mobile/sign/SignUtil.java)

## License
- unidbg uses software libraries from [Apache Software Foundation](http://apache.org).

## Thanks
- [unicorn](https://github.com/unicorn-engine/unicorn)
- [dynarmic](https://github.com/zhkl0228/yuzu-dynarmic)
- [HookZz](https://github.com/jmpews/Dobby)
- [xHook](https://github.com/iqiyi/xHook)
- [AndroidNativeEmu](https://github.com/AeonLucid/AndroidNativeEmu)
- [usercorn](https://github.com/lunixbochs/usercorn)
- [keystone](https://github.com/keystone-engine/keystone)
- [capstone](https://github.com/aquynh/capstone)
- [idaemu](https://github.com/36hours/idaemu)
- [jelf](https://github.com/fornwall/jelf)
- [whale](https://github.com/asLody/whale)
- [kaitai_struct](https://github.com/kaitai-io/kaitai_struct)
- [fishhook](https://github.com/facebook/fishhook)
- [runtime_class-dump](https://github.com/Tyilo/runtime_class-dump)
- [mman-win32](https://github.com/mcgarrah/mman-win32)

## Stargazers over time

[![Stargazers over time](https://api.star-history.com/svg?repos=zhkl0228/unidbg&type=Date)](https://star-history.com/#zhkl0228/unidbg&Date)

