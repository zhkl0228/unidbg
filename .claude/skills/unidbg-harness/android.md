# Android targets

Read [SKILL.md](SKILL.md) first: the patching loop and its rules apply here.

## Scaffold

A harness that extends `AbstractJni`, so the JNI patches live in the same class:

```java
package com.example;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.*;
import com.github.unidbg.memory.Memory;

import java.io.File;

public class FooHarness extends AbstractJni {

    private final AndroidEmulator emulator;
    private final VM vm;
    private final Module module;

    FooHarness() {
        emulator = AndroidEmulatorBuilder.for64Bit()            // for32Bit() when the APK only has armeabi-v7a
                .setProcessName("com.example.app")             // the package name: /proc/self/cmdline reports it
                .setRootDir(new File("target/rootfs/foo"))     // the emulated file system, see "Files"
                .build();
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));    // system libraries of Android 6.0

        // File resolvers and property hooks go here.

        vm = emulator.createDalvikVM(new File("unidbg-android/src/test/resources/com/example/app.apk"));
        vm.setJni(this);
        vm.setVerbose(true);                                   // logs every JNI call the target makes
        emulator.getSyscallHandler().setVerbose(true);         // logs file opens, reads and closes

        // Virtual modules go here: they need the VM, and must come before loadLibrary.

        DalvikModule dm = vm.loadLibrary(new File("unidbg-android/src/test/resources/com/example/libfoo.so"), true);
        module = dm.getModule();
        dm.callJNI_OnLoad(emulator);
    }

    String sign(String input) {
        DvmClass cls = vm.resolveClass("com/example/Native");
        StringObject out = cls.callStaticJniMethodObject(emulator, "sign(Ljava/lang/String;)Ljava/lang/String;", input);
        return out.getValue();
    }

    public static void main(String[] args) throws Exception {
        FooHarness harness = new FooHarness();
        System.out.println(harness.sign("reference input"));
        harness.emulator.close();
    }
}
```

- **APK or not.** `createDalvikVM(apkFile)` lets the built-in JNI answer package name, version and signature queries from the real APK, and serves its assets. Without the APK use `createDalvikVM()`; then those queries become patches of their own.
- **`loadLibrary(file, true)`** runs the library's init functions (`.init_array`) even when some of its imports did not resolve; with `false` such a library skips them, with an INFO line `symbol is missing before init`. `callJNI_OnLoad` is separate, so it can be skipped or delayed.
- **The app's other libraries.** With the APK given, `vm.loadLibrary("bar", true)` loads `libbar.so` from it, or from a split of it: any APK in the same directory with the same package and version, whatever its name. Load a library the target depends on before the target.
- **Libraries that native code loads.** `dlopen` and `android_dlopen_ext` of the target load what a device would: a library of the APK or of the system by its name, and any file that the target can open by its path, also one it has just written, `/proc/self/fd/<n>` or a descriptor. `dlerror` has the words of a device. `memory.addModuleListener(...)` tells of each library that arrives.
- **The SDK level.** `AndroidResolver(23)`, Android 6.0, is the one with both 32-bit and 64-bit system libraries, and the one most targets are tried with. Take `AndroidResolver(36)`, Android 16 and 64-bit only, when the target needs a function that Android 6.0 does not have (`UnsupportedOperationException: libfoo.so calls <name>, which no loaded library has`), or when it checks for a newer system. On a device its `malloc` gives pointers with `0xb4` in the top byte, here it does not, as for an app with `android:allowNativeHeapPointerTagging="false"`.
- **Dependencies.** A missing dependency is only an INFO line and the library still loads: `libfoo.so load dependency libandroid.so failed`. It matters once the target calls into it: the call fails with `UnsupportedOperationException: libfoo.so calls AAssetManager_open, which no loaded library has`. Then register the virtual module (see "Virtual modules") or load the app's own library first with `vm.loadLibrary`.

## Find and call the entry

`vm.setVerbose(true)` shows how the target exposes its methods:

```
RegisterNative(org/telegram/tgnet/ConnectionsManager, native_getCurrentTimeMillis(I)J, RX@0x12208ed8[libtmessages.29.so]0x208ed8)
Find native function Java_org_telegram_messenger_Utilities_pbkdf2 => RX@0x121f9ca8[libtmessages.29.so]0x1f9ca8
```

The first is a method registered in `JNI_OnLoad`, the second a static `Java_` export. Both are called the same way, by class and Java signature:

```java
DvmClass cls = vm.resolveClass("org/telegram/messenger/Utilities");
// static native method; arguments: String, byte[], int, long, boolean, DvmObject
cls.callStaticJniMethod(emulator, "pbkdf2([B[B[BI)V", password, salt, dst, iterations);
// instance native method
DvmObject<?> obj = cls.newObject(null);
boolean ok = obj.callJniMethodBoolean(emulator, "check(Ljava/lang/String;)Z", "abc");
```

The families are `callStaticJniMethod` / `callJniMethod` (void), `...Int`, `...Long`, `...Boolean`, `...Object`. A `String`, an array of a primitive type, a `String[]` or an `Object[]` is wrapped for you; when the native code writes into an array and you need what it wrote, pass a `ByteArray` and read `getValue()` afterwards:

```java
ByteArray dst = new ByteArray(vm, new byte[64]);
cls.callStaticJniMethod(emulator, "pbkdf2([B[B[BI)V", password, salt, dst, iterations);
byte[] key = dst.getValue();
```

For a direct `ByteBuffer` pass a `DirectByteBuffer` (package `dvm.api`), whose value is a pointer to its memory in the emulator. A buffer that native code makes and returns is one too:

```java
DirectByteBuffer buffer = DirectByteBuffer.allocate(vm, data.length);
buffer.getValue().write(data);
cls.callStaticJniMethod(emulator, "encrypt(Ljava/nio/ByteBuffer;I)V", buffer, data.length);
byte[] result = buffer.getValue().getByteArray(0, buffer.capacity());
```

**A failed run does not throw at the call.** When the emulation fails (a JNI method nobody handles, an invalid memory access), unidbg logs a WARN and the call returns -1: `callStaticJniMethodObject` returns `null`. `emulator.getFailure()` then has the exception, and is null when the call succeeded: throw it where a wrong result must not go on. `callJNI_OnLoad` does throw, `Illegal JNI version: 0xffffffff, because JNI_OnLoad of libfoo.so failed: ...` with the exception as its cause. Always read the log for the first WARN, rather than the exception the harness ends with.

On every backend but KVM these calls also work inside a JNI patch or a hook callback, while native code runs: when the Java method the target calls is itself backed by a native method, call that one from the patch and return its result. The function that called keeps its registers and stack.

Not a JNI method:

```java
Number ret = module.findSymbolByName("foo_encrypt").call(emulator, "input", 5);   // exported C function
Number ret2 = module.callFunction(emulator, 0x1f9ca8, arg0, arg1);                // by offset; +1 for a Thumb function on 32-bit
```

`call` writes a `String` argument to memory as a C string and passes its address. For a buffer, allocate it: `MemoryBlock block = emulator.getMemory().malloc(size, true)`, write with `block.getPointer().write(...)`, pass `block.getPointer()`, and `block.free()` afterwards.

## JNI

When the native code calls a Java method, reads a field or creates an object that nobody handles, the run fails like this (a real run over JNA's `libjnidispatch.so`):

```
WARN [com.github.unidbg.linux.ARM64SyscallHandler] ... handleInterrupt intno=2, NR=2139062143, svcNumber=0x16e, PC=unidbg@0xfffe0774, LR=RX@0x120097c4[libjnidispatch.so]...
java.lang.UnsupportedOperationException: java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;
	at com.github.unidbg.linux.android.dvm.AbstractJni.callStaticObjectMethod(AbstractJni.java:567)
	...
Exception in thread "main" java.lang.IllegalStateException: Illegal JNI version: 0xffffffff, because JNI_OnLoad of libjnidispatch.so failed: java.lang.UnsupportedOperationException: java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;
```

- The **message** is the signature to handle: `class->method(args)return` for a method, `class->field:type` for a field.
- The **top `AbstractJni` frame** is the method to override. The JNI function the native code used decides it: `CallStaticObjectMethod` arrives at `callStaticObjectMethod(..., VarArg)`, `CallStaticObjectMethodV` and `CallStaticObjectMethodA` at `callStaticObjectMethodV(..., VaList)`. Override the one in the trace, with the `String signature` parameter (the `DvmMethod` overloads delegate to it).
- `syscall=` in the WARN names the JNI function the native code called (`syscall=CallStaticObjectMethodV`).
- `vm.setVerbose(true)` prints a JNI call after it succeeded, so the failing call is in the exception, not in the verbose log.
- The **last exception** (`Illegal JNI version`) is only the consequence, with the first one as its cause: `JNI_OnLoad` failed and returned -1. Without a cause the library itself returned -1.

The patch, with the value Android gives:

```java
@Override
public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
    switch (signature) {
        case "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;": {
            String key = (String) varArg.getObjectArg(0).getValue();
            if ("file.encoding".equals(key)) {
                return new StringObject(vm, "UTF-8"); // System.getProperty("file.encoding") on the device
            }
            break;
        }
    }
    return super.callStaticObjectMethod(vm, dvmClass, signature, varArg);
}
```

Each case handles exactly the arguments seen, and everything else falls through to `super`, which throws with the signature: an unseen key is a new question for the device, not a default.

What to override, by what the native code does:

| Native code | Override (the `String signature` variant) |
|---|---|
| calls a static method | `callStatic<Type>Method` / `callStatic<Type>MethodV` |
| calls an instance method | `call<Type>Method` / `call<Type>MethodV` |
| creates an object | `newObject` / `newObjectV`, `allocObject` |
| reads / writes a field | `get<Type>Field`, `set<Type>Field` |
| reads / writes a static field | `getStatic<Type>Field`, `setStatic<Type>Field` |

`<Type>` is the return or field type: `Object`, `Boolean`, `Byte`, `Char`, `Short`, `Int`, `Long`, `Float`, `Double`, and `Void` for a method.

Arguments: `varArg.getObjectArg(i)` (a `DvmObject<?>`; `.getValue()` is the Java value), `getIntArg(i)`, `getLongArg(i)`, `getFloatArg(i)`, `getDoubleArg(i)`; `VaList` has the same methods. `dvmObject.getValue()` is the receiver's Java value.

Values to return:

- `new StringObject(vm, "...")`, `new ByteArray(vm, bytes)`, `new ArrayObject(obj1, obj2)` for `Object[]`.
- An object of an app or Android class: `vm.resolveClass("android/content/Context").newObject(value)`. `value` is any Java object kept with it: later calls on this object get it back from `dvmObject.getValue()`, so state (fields, a backing `Map`) lives there.
- A real JDK object: `ProxyDvmObject.createObject(vm, new HashMap<>())`.
- A `java.lang.reflect.Method`, `Constructor` or `Field` of an app or Android class, which native code turns into an id with `FromReflectedMethod` / `FromReflectedField`: `vm.resolveClass("android/content/Context").newReflectedMethod("getSharedPreferencesPath", "(Ljava/lang/String;)Ljava/io/File;", false)` (`"<init>"` for a constructor, `true` for a static one), `newReflectedField("sCache", "Ljava/util/Map;", true)`. The call through that id then arrives with the signature of the class. The object that `ToReflectedMethod` or `ToReflectedField` gives native code is such a one: its value is the `DvmMethod` or `DvmField`, whose `getSignature()` tells the member when a call on the object (`java/lang/reflect/Method->invoke(...)`) arrives.
- Primitives are returned as they are; `boolean` as `true` / `false`.

Class hierarchy: a method or field is found by its id, so a call through an interface or a base class (`java/util/Map->put` on a `HashMap`) reaches the `Jni` callback with the class the native code got the id from. A WARN tells when the class of the object is not known to be one: `IsInstanceOf` and `GetSuperclass` answer from what is declared, so declare the relation, `vm.resolveClass("java/util/HashMap", vm.resolveClass("java/util/Map"))`, also after the class was used. The first class after the name is the superclass, the rest are interfaces. When the WARN says the object is the class itself, the harness returned `vm.resolveClass("X")` where an object belongs: return `vm.resolveClass("X").newObject(value)`.

A class the device does not have (an Xposed or Frida class the target probes for with `FindClass`): `vm.addNotFoundClass("de/robv/android/xposed/XposedBridge")` makes `FindClass` fail with `NoClassDefFoundError`, as on a clean phone. For a method or field that the class does not have on the device, override `acceptMethod` or `acceptField` and return `false` for its signature: the id is `NULL`, with a `NoSuchMethodError` or `NoSuchFieldError` pending.

The built-in `AbstractJni` already answers common framework calls: `Context` service names, `PackageManager->getPackageInfo` with the APK's signatures and version, `ActivityThread->currentApplication`, `MessageDigest`, `Cipher`, `String(byte[])` and more. Do not use `FallbackJni`: it answers every call nobody handles with `0`, `false` or `null`, which is the placeholder the rules forbid.

**JDK classes for real.** `ProxyClassFactory` runs calls into classes on the harness classpath (the JDK, or Java classes you write under the same names) with real Java code, and hands what it cannot find to the fallback JNI:

```java
ProxyClassFactory factory = new ProxyClassFactory();
factory.setFallbackJni(this);
vm.setDvmClassFactory(factory);
```

With a factory, `vm.setJni` is not asked for the classes it creates, so pass your JNI as the fallback. It answers with the **host** JVM: `System.getProperty`, `Locale`, `TimeZone` and the like return the PC's values, not the phone's. Patch device-specific ones in the fallback JNI anyway.

### Structures of the Java runtime

A `jmethodID` or `jfieldID` is the address of a structure native code can read, as on the device: an `ArtMethod` or `ArtField` with `AndroidResolver(23)` and `AndroidResolver(36)`, a Dalvik `Method` or `Field` with `AndroidResolver(19)`. The Javadoc of `ArtMembers`, `ArtMembers36` and `DalvikMembers` lists their fields and which of them are real: the native function of a registered method is, and of the access flags static, native and constructor.

What unidbg does not have is easy to tell from a real value:

- **A number reads `0x88888888`** (`dex_method_index_`, the offset of a field). When it turns up in a register or a trace, the target read one: it is not the device's value.
- **A pointer leads to an address that is never mapped** (the class, code of `libart.so`), and a read there fails with the name of what is missing:

```
WARN [com.github.unidbg.arm.AbstractARMEmulator] ... Read memory failed: address=0xe6000000 (ClassObject of com/test/Ids+0x0), size=4, value=0x0, PC=...
```

A target that gets here works on the runtime itself: it hooks Java methods, or checks whether somebody did. Find out what it does with the value before supplying one: a value read from a phone fits only when the phone runs the same Android version, as the structures change from one to the next.

The object arguments of a native method are, with `AndroidResolver(23)` and `AndroidResolver(36)`, addresses on the stack, valid until the method returns, as on a device. To pass an object to a function called by address, use `vm.addLocalObject(obj)`:

```java
module.callFunction(emulator, 0x1f9ca8, vm.getJNIEnv(), vm.addLocalObject(obj), vm.addLocalObject(new StringObject(vm, "input")));
```

When that function is a JNI method, one that the library registers elsewhere or later, bind it to a class instead: the arguments are wrapped, the result is an object, and the references end with the call.

```java
cls.registerNative("sign", "(Ljava/lang/String;)Ljava/lang/String;", UnidbgPointer.pointer(emulator, module.base + 0x1f9ca8)); // +1 for Thumb
StringObject out = cls.callStaticJniMethodObject(emulator, "sign(Ljava/lang/String;)Ljava/lang/String;", "input");
```

## Files

With `emulator.getSyscallHandler().setVerbose(true)` every open is printed:

```
File opened '/proc/stat' with oflags=0x80000 from RX@0x12a42854[libc.so]0x22854
File opened '/proc/self/status' with oflags=0x0 errno is 2 from RX@0x12a42854[libc.so]0x22854
```

`from` is where the syscall was made: inside libc for an ordinary `open`, the target's own offset when it makes the syscall itself. To find which code of the target opened a file, set a breakpoint on that libc address and look at the call stack (`bt`). `errno is 2` is a file the target looked for and did not get. Whether it matters depends on what the target does next: a root check that expects `/system/xbin/su` to be missing is satisfied by errno 2.

Answer files with an `IOResolver`, registered before `loadLibrary`:

```java
public class FooHarness extends AbstractJni implements IOResolver<AndroidFileIO> {
    // in the constructor: emulator.getSyscallHandler().addIOResolver(this);

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String pathname, int oflags) {
        switch (pathname) {
            case "/proc/self/cmdline": // the package name, NUL-terminated, as the device has it
                return FileResult.success(new ByteArrayFileIO(oflags, pathname, "com.example.app\0".getBytes(StandardCharsets.UTF_8)));
            case "/data/app/com.example.app-1/base.apk": // the path the target opened, the real APK
                return FileResult.success(new SimpleFileIO(oflags, new File("unidbg-android/src/test/resources/com/example/app.apk"), pathname));
            case "/data": // the target probes whether /data is readable: an app gets EACCES
                return FileResult.failed(UnixEmulator.EACCES);
        }
        return null; // not handled: the next resolver, then the root directory
    }
}
```

- `FileResult.success(io)`, `FileResult.failed(errno)`, `null` (not mine). Resolvers added later are asked first.
- `ByteArrayFileIO(oflags, path, bytes)` for generated content (what the target writes to it stays in memory), `SimpleFileIO(oflags, file, path)` for a file from the device, `DirectoryFileIO(oflags, path, dir)` for a directory. `SimpleFileIO` writes what the target writes to the host file, so give it a copy.
- Instead of code, a device file can be placed under the root directory at the same path: `target/rootfs/foo/proc/sys/kernel/random/boot_id` answers `/proc/sys/kernel/random/boot_id`. Files the target writes land there too.
- `stat` gives a file the permissions `0644` and the owner 0, a directory `0755`, and the times of the host file. When the target checks others, set them before it runs: `((LinuxFileSystem) emulator.getFileSystem()).getInode(file).setMode(0600)`, `setOwner(10123, 10123)`, `setTimes(null, FileTime.fromMillis(...))`, with the host file, or the path as a string for a `ByteArrayFileIO`.

Common files and how to answer them:

| Path | Read for | Answer |
|---|---|---|
| `/proc/self/cmdline` | the process name | the package name with a trailing NUL |
| `/proc/self/status` | `TracerPid` (debugger check) | the device's file, `TracerPid: 0`, `Pid`/`Tgid` = `emulator.getPid()` |
| `/proc/self/maps` | loaded libraries (Frida, Xposed), the APK path | by default unidbg lists the emulated modules. When the target looks for one line (its APK, a library), answer with only the lines it reads; a real `maps` file names addresses that do not exist here, and a target that reads them crashes |
| `/data/app/<package>-<n>/base.apk` | signature and integrity checks | the real APK, at the exact path from the log |
| `/proc/sys/kernel/random/boot_id`, `/sys/devices/system/cpu/...` | device fingerprint | the device's file |
| `/proc/version`, and `uname`, which gives the release and the version from it | the version of the kernel | the device's file. By default it is that of a Nexus 5X with Android 6.0, a Nexus 5 with 4.4 or the emulator with 16, by the libraries |
| `/proc/net/tcp`, `/proc/net/unix` | proxies, Frida's port | leave unanswered: newer Android denies them to apps |

## System properties

`__system_property_get` reads the properties of the bundled Android image, which with `AndroidResolver(36)` is that of the emulator in the Android SDK (`ro.product.model` is `Android SDK built for arm64`). Answer the target's properties with the device's:

```java
SystemPropertyHook propertyHook = new SystemPropertyHook(emulator);
propertyHook.setPropertyProvider(key -> {
    System.out.println("property " + key);    // every property the target asks for
    switch (key) {
        case "ro.build.version.sdk": return "33"; // adb shell getprop ro.build.version.sdk
        case "ro.product.model": return "Pixel 7";  // adb shell getprop ro.product.model
    }
    return null; // not handled: the bundled value
});
memory.addHookListener(propertyHook);           // before loadLibrary
```

The other ways to read a property (`__system_property_find` with `__system_property_read` or `__system_property_read_callback`) give these values too. Values longer than 91 bytes are refused, except with `AndroidResolver(36)`, where `__system_property_read_callback` gives them, as on a device. `adb shell getprop` lists all of the device's.

## Library functions

When a libc or system-library function gives an answer the target rejects (its thread id, a time), replace the function:

```java
Dobby dobby = Dobby.getInstance(emulator);
dobby.replace(module.findSymbolByName("gettid"), new ReplaceCallback() { // a symbol the target imports, or one of libc's
    @Override
    public HookStatus onCall(Emulator<?> emulator, HookContext context, long originFunction) {
        return HookStatus.LR(emulator, emulator.getPid()); // return this value without running the function
    }
});
```

`HookStatus.LR(emulator, value)` returns `value` at once; `HookStatus.RET(emulator, originFunction)` runs the original, after you looked at or changed the arguments (`context.getPointerArg(0)`, `context.getIntArg(1)`). To hook only the calls coming from one library, through its import table, use xHook:

```java
IxHook xHook = XHookImpl.getInstance(emulator);
xHook.register("libfoo.so", "gettid", new ReplaceCallback() { ... });
xHook.refresh();
```

## Programs

`popen`, `system`, and `vfork` with `execve` start a program, of which there is none in unidbg. The WARN `No ProgramRunner ran the program that the guest starts` tells which: `args=[sh, -c, getprop ro.serialno]` is the command of a `popen`. Give what it prints on the device (`adb shell`):

```java
((AndroidSyscallHandler) emulator.getSyscallHandler()).setProgramRunner((emu, program) -> {
    switch (program.getCommand()) {                     // of popen and system; else the arguments, see getPath and getArgs
        case "cat /proc/self/cmdline":
            program.getOutput().write("com.example.app\0".getBytes(StandardCharsets.UTF_8));
            return 0;                                   // the exit status
    }
    return ProgramRunner.NOT_FOUND;                     // popen and system give the exit status 127
});
```

Without a `ProgramRunner` `fork` fails with `ENOSYS`. With one it works for a child that does no more than start a program. The parent waits until the child calls `execve` or `_exit`, so a child that watches the parent for ever hangs: override `fork` in a syscall handler of your own (next section) to return -1 then.

## Syscalls

A syscall unidbg does not implement fails with `ENOSYS`, as with a kernel that does not have it, and the target goes on. A WARN has its name, its number (arm64 and arm differ), what the target gave it, and in `LR` the code that made it:

```
WARN [com.github.unidbg.linux.AndroidSyscallHandler] (AndroidSyscallHandler:...) - The system call userfaultfd is not implemented and fails with ENOSYS: NR=282, arguments=[0x800, 0x0, 0x0, 0x0, 0x0, 0x0], LR=RX@0x40000770[libfoo.so]0x770
```

Other WARNs of this kind: a call that is for the whole system, such as `mount` or `sethostname`, "fails with EPERM, as for an app", and one that is given an address without memory "fails with EFAULT", which some libraries do on purpose to find out what is mapped.

A WARN `handleInterrupt ...` with a non-zero `svcNumber` is not a syscall but one of unidbg's own trampolines, such as a JNI call: read the exception that follows it.

Handle a syscall that is missing in a syscall handler of your own, plugged in through subclasses of the builder and the emulator:

```java
class FooSyscallHandler extends ARM64SyscallHandler {          // ARM32SyscallHandler for 32-bit
    FooSyscallHandler(SvcMemory svcMemory) {
        super(svcMemory);
    }

    @Override
    protected boolean handleUnknownSyscall(Emulator<?> emulator, int NR) {
        Backend backend = emulator.getBackend();
        switch (NR) {
            case 282: // userfaultfd, which the device refuses to the app
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, -UnixEmulator.EPERM); // the return value, or the negative errno
                return true;
        }
        return super.handleUnknownSyscall(emulator, NR);
    }
}

AndroidEmulator emulator = new AndroidEmulatorBuilder(true) {
    @Override
    public AndroidEmulator build() {
        return new AndroidARM64Emulator(processName, rootDir, backendFactories) {
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return new FooSyscallHandler(svcMemory);
            }
        };
    }
}.setProcessName("com.example.app").build();
```

A syscall that is implemented but answers wrongly (a clock it does not know, a `fstat` that gives zeros) is fixed by overriding its method in the same handler. When that method is `final`, or the syscall sits in the big switch, override `handleSyscall(emulator, NR)` instead: it runs before the built-in ones, and `true` means handled.

TCP and UDP sockets of the target are real ones of the host: what it sends leaves the machine, and an answer has to come from the peer. To keep a connection from being made, answer the syscall in `handleSyscall` (`connect` is 203 on arm64 and 283 on arm32), for example with `-UnixEmulator.ECONNREFUSED` in `x0`.

Local sockets (`AF_UNIX`) stay in the emulator: what the target itself listens at can be reached, by a file or an abstract name, also with descriptors sent over it. The services of a device are not there, except `dnsproxyd` and the log, so `connect` fails as it does when nobody listens (INFO `The local socket /dev/socket/xxx cannot be reached`). When the target needs the answer of one, let Java give it:

```java
@Override
protected AndroidFileIO createLocalSocketIO(Emulator<?> emulator, int sdk) {
    return new LocalSocketIO(emulator, sdk) {    // com.github.unidbg.linux.file.LocalSocketIO
        @Override
        protected SocketHandler resolveHandler(String path) {    // an abstract name comes without its first zero
            return "com.example.service".equals(path) ? new ExampleService() : super.resolveHandler(path);
        }
    };
}
```

`ExampleService` implements `LocalSocketIO.SocketHandler`: `handle(byte[] request)` returns the reply to what the target wrote, and `fstat(stat)` returns 0.

64-bit code that reads an ID register of the CPU (`mrs x0, midr_el1`, `mrs x0, id_aa64isar0_el1`) gets what Linux gives user code, here on a Cortex-A53. When the result depends on the model of the device, override `readIdRegister(backend, crm, op2)` in the handler: `MIDR_EL1` is `(0, 0)`, `ID_AA64PFR0_EL1` `(4, 0)`, `ID_AA64ISAR0_EL1` `(6, 0)`. Return `super.readIdRegister(backend, crm, op2)` for the others.

`getauxval(AT_HWCAP)` and `/proc/self/auxv` tell of the same features, on arm32 of those of an ARMv7 CPU with NEON. A crypto library picks its code by them: OpenSSL and BoringSSL run AES with the `aese` instruction instead of their tables. Override `getHwcap(backend)` and `getHwcap2()` in the handler for another device, or return 0 from `getHwcap` to have a library use the code for any CPU, which is easier to trace. `/proc/cpuinfo` is not there: give the one of the device with an `IOResolver`.

The network interfaces the target sees with `ioctl` and netlink are those of the host, without a MAC address: `SIOCGIFHWADDR` fails with `EACCES`, as for an app since Android 6. When it wants others (WARN `No network interface wlan0 among [eth0, lo]`), or gets a MAC address on the device (`hwAddr` of a longer `NetworkIF` constructor, the longest of which also takes the length of the prefix), override `getNetworkIFs()` in the handler:

```java
@Override
public List<NetworkIF> getNetworkIFs() throws IOException {    // com.github.unidbg.linux.file.NetworkIF
    return Arrays.asList(
            new NetworkIF(1, "lo", (Inet4Address) InetAddress.getByName("127.0.0.1")),
            new NetworkIF(23, "wlan0", (Inet4Address) InetAddress.getByName("192.168.1.100"), (Inet4Address) InetAddress.getByName("192.168.1.255")));
}
```

## Threads

A thread the target starts (`pthread_create`) never runs unless the thread dispatcher is on: `emulator.getSyscallHandler().setEnableThreadDispatcher(true)`, before `loadLibrary`. Turn it on when the target waits for a thread it started, or the result is computed in one: a run that hangs after the warning `The guest waits for another thread, which never runs because the thread dispatcher is off` is such a one. A `read`, `recv`, `accept`, `poll`, `select` or `epoll_wait` that waits then lets the other threads run; without it, one that waits for another thread never returns.

Threads run one at a time: until the one that runs waits, or has run for 100 ms while others want to. A target that spins until another thread has done something thus goes on, but slowly: `emulator.getThreadDispatcher().setTimeSlice(5, TimeUnit.MILLISECONDS)` makes the turns shorter. `setTimeSlice(0, TimeUnit.MILLISECONDS)` has threads and the signals of timers wait for a system call, for a run to be the same each time.

A timer of the target (`setitimer`, `alarm`, `timer_create`) sends its signal while the target runs, spinning or not, as on a device. The function of a `SIGEV_THREAD` timer runs in a thread, which needs the thread dispatcher. When a timer only checks for a debugger or reports to a server, override `setitimer(emulator)` or `timer_settime(emulator)` in the handler to return 0: it then never expires.

## Virtual modules

Some system libraries are provided in Java rather than loaded: `libandroid.so` (`AndroidModule`, the asset manager), `libjnigraphics.so` (`JniGraphics`, bitmaps) and `libmediandk.so` (`MediaNdkModule`, `AMediaDrm`). Register the ones the target calls, after `createDalvikVM` and before `loadLibrary`:

```java
new AndroidModule(emulator, vm).register(memory);
new JniGraphics(emulator, vm).register(memory);
```

## Capturing values with Frida

Every value a patch returns should come from the device. Ask the device the same question unidbg could not answer, in the same app, with Frida:

```bash
frida -U -f com.example.app -l capture.js   # spawn the app with the script
frida -U -n Example -l capture.js           # or attach to the running app
```

Frida 17 dropped the static `Module.findExportByName(lib, name)`: use `Process.getModuleByName(lib).getExportByName(name)`. The `frida` CLI still provides the `Java` bridge.

**The reference sample**: the native method's input and output, hooked on its Java side:

```js
const hex = bytes => Array.from(new Uint8Array(bytes), b => (b & 0xff).toString(16).padStart(2, "0")).join("");
Java.perform(() => {
  const Native = Java.use("com.example.Native");
  Native.sign.overload("java.lang.String").implementation = function (input) {
    const out = this.sign(input);
    console.log(JSON.stringify({ input, out }));
    return out;
  };
});
```

**A Java method or field the native code reads** (the signature from `UnsupportedOperationException`):

```js
Java.perform(() => {
  const System = Java.use("java.lang.System");
  System.getProperty.overload("java.lang.String").implementation = function (key) {
    const value = this.getProperty(key);
    console.log(`System.getProperty(${key}) = ${value}`);
    return value;
  };
  console.log(Java.use("android.os.Build").MODEL.value);   // a static field
});
```

A Java hook sees every caller, not only the native code; capture during the call of the reference sample.

**A file, a libc function, a property** read by the target's library only: filter by the caller.

```js
function fromTarget(context, name) {
  const m = Process.findModuleByAddress(context.returnAddress);
  return m !== null && m.name === name;
}
const libc = Process.getModuleByName("libc.so");
Interceptor.attach(libc.getExportByName("openat"), {
  onEnter(args) { if (fromTarget(this, "libfoo.so")) console.log("openat", args[1].readUtf8String()); }
});
Interceptor.attach(libc.getExportByName("__system_property_get"), {
  onEnter(args) { this.key = args[0].readUtf8String(); this.out = args[1]; this.mine = fromTarget(this, "libfoo.so"); },
  onLeave() { if (this.mine) console.log(this.key, "=", this.out.readUtf8String()); }
});
```

Then pull the files it opened with `adb shell cat` / `adb pull`; for `/proc/self/...` read `/proc/<pid>/...` of the app (root) while it runs.

**A library loaded later**: the script starts before the app loads its library, so hook it once loaded:

```js
Interceptor.attach(Process.getModuleByName("libdl.so").getExportByName("android_dlopen_ext"), {
  onEnter(args) { this.path = args[0].readUtf8String(); },
  onLeave() { if (this.path.endsWith("/libfoo.so")) hookTarget(Process.getModuleByName("libfoo.so")); }
});
```

**An address inside the library** (an internal function, the instruction after a raw `svc`): `module.base.add(offset)` with `Interceptor.attach`, reading `this.context.x0` (or `r0`).

**Time and randomness**: if the output changes from run to run, capture `System.currentTimeMillis`, `clock_gettime` / `gettimeofday` or the random source the library uses in the same session as the reference sample, and return those values from the harness.
