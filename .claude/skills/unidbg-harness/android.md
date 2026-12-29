# Android targets

Read [SKILL.md](SKILL.md) first: the patching loop and its rules apply here.

## Scaffold

A harness that extends `AbstractJni`, so the JNI patches live in the same class:

```java
package com.example;

import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.*;

public class FooHarness extends AbstractJni {

    private final AndroidApp app;

    FooHarness() {
        app = AndroidApp.open("unidbg-android/src/test/resources/com/example/app.apk");
        app.setJni(this);
        app.setVerbose(true);      // logs every JNI call the target makes, and its file opens, reads and closes

        // File resolvers, the property provider and virtual modules go here, before the target is loaded.

        app.loadLibrary("foo");    // libfoo.so of the APK or of a split of it, and its JNI_OnLoad
    }

    String sign(String input) {
        return app.callJni("com/example/Native", "sign(Ljava/lang/String;)Ljava/lang/String;", input);
    }

    public static void main(String[] args) {
        FooHarness harness = new FooHarness();
        System.out.println(harness.sign("reference input"));
        harness.app.close();
    }
}
```

In what follows `emulator` is `app.getEmulator()`, `memory` is `emulator.getMemory()`, `vm` is `app.getVM()`, and `module` what `app.loadLibrary` returns.

- **What to open.** An APK, a directory with what was in one, a `.so` file or a program. With the APK the built-in JNI answers queries for the package name, the version and the signature from the real one, and serves its assets, so prefer it; with a `.so` file alone those queries become patches of their own. `app.load()` loads the `.so` file that was opened, and `app.run("arg", ...)` runs the program and gives its exit status. The program may be linked statically, as those written in Go are. A library that is not in the APK is loaded with `app.loadLibrary(new File(...))`.
- **The app as installed.** The target finds its own files in `/data/app/<package name>-1` without a harness of its own: `base.apk` is the APK that was opened, `split_<name>.apk` are its splits, and `lib/arm64/` or `lib/arm/` has the libraries. `Context.getPackageCodePath()` and `getPackageResourcePath()`, and the `sourceDir`, `publicSourceDir` and `nativeLibraryDir` of its `ApplicationInfo` give the same paths. An `IOResolver` or a file under the root directory that has one of the paths comes first. Its data directory `/data/data/<package name>` is there from the start, and `/data/user/0/<package name>` is another name of it, so a file that a harness puts below `data/data` of the root directory is found by both.
- **What is found out.** The process gets the package name (`/proc/self/cmdline` has it), the root directory is `~/.unidbg/rootfs/<package name>`, and the emulator is a 64-bit one when the APK has 64-bit libraries. To have it otherwise: `AndroidApp.builder(new File("app.apk")).set64Bit(false).setProcessName("com.example.app:push").setRootDir(new File("target/rootfs/foo")).addBackendFactory(new DynarmicFactory(true)).open()`.
- **Its user.** The process of an APK is that of an app, u0_a100 with the user id 10100: `getuid`, `Process.myUid()` and `ApplicationInfo.uid` have it, the groups are those that zygote gives an app, it has no capabilities (`setuid` and `chown` fail with `EPERM`), and since SDK level 26 a filter for its system calls (`PR_GET_SECCOMP` gives 2), which lets all of them pass. What the target makes belongs to it, as do `/data/data` and `/data/user`; `/data/app` belongs to `system`. An app of another number: `AndroidApp.builder(...).setUid(10234)`, as root: `setUid(0)`, which is what an ELF file is opened as. A harness without `AndroidApp` runs as root unless it calls `((AndroidSyscallHandler) emulator.getSyscallHandler()).setUser(emulator, 10100)` after it has set the library resolver.
- **The app's other libraries.** A split of the APK is any APK in the same directory with the same package and version, whatever its name. Load a library the target depends on before the target.
- **`JNI_OnLoad` apart.** `app.loadLibrary` runs the init functions (`.init_array`), even when some imports of the library did not resolve, and then `JNI_OnLoad`. To skip or delay the latter: `DalvikModule dm = vm.loadLibrary("foo", true)`, and `dm.callJNI_OnLoad(emulator)`; with `false` a library with unresolved imports skips its init functions, with an INFO line `symbol is missing before init`.
- **Libraries that native code loads.** `dlopen` and `android_dlopen_ext` of the target load what a device would: a library of the APK or of the system by its name, and any file that the target can open by its path, also one it has just written, a library inside an APK (`/data/app/com.example.app-1/base.apk!/lib/arm64-v8a/libfoo.so`, one that is not compressed), `/proc/self/fd/<n>` or a descriptor. `dlerror` has the words of a device. `memory.addModuleListener(...)` tells of each library that arrives, before its init functions run: there `module.setInitFunctionListener(...)` tells of each of them, before it runs and after, which is where a library that unpacks itself can be dumped.
- **The SDK level.** 64-bit code gets the system libraries of 36, Android 16, and 32-bit code those of 23, Android 6.0: the latest that there are for each. Take 23 for 64-bit code too, with `setSdk(23)` of the builder, when the target was sampled on an older device, takes another way on a newer system, or patches or reads the insides of `libc.so`. A function that Android 6.0 does not have gives `UnsupportedOperationException: libfoo.so calls <name>, which no loaded library has` there. On a device the `malloc` of Android 16 gives pointers with `0xb4` in the top byte, here it does not, as for an app with `android:allowNativeHeapPointerTagging="false"`.
- **Dependencies.** A missing dependency is only an INFO line and the library still loads: `libfoo.so load dependency libandroid.so failed`. It matters once the target calls into it: the call fails with `UnsupportedOperationException: libfoo.so calls AAssetManager_open, which no loaded library has`. Then register the virtual module (see "Virtual modules") or load the app's own library first with `app.loadLibrary`.

`AndroidApp` only puts together what can be used by itself as well: `AndroidEmulatorBuilder`, `memory.setLibraryResolver(new AndroidResolver(23))`, `emulator.createDalvikVM(apk)`, `vm.loadLibrary`. An older harness that does it step by step needs no change but to drop `setEnableThreadDispatcher(true)`, which is gone.

## Find and call the entry

`vm.setVerbose(true)` shows how the target exposes its methods:

```
RegisterNative(org/telegram/tgnet/ConnectionsManager, native_getCurrentTimeMillis(I)J, RX@0x12208ed8[libtmessages.29.so]0x208ed8)
Find native function Java_org_telegram_messenger_Utilities_pbkdf2 => RX@0x121f9ca8[libtmessages.29.so]0x1f9ca8
```

The first is a method registered in `JNI_OnLoad`, the second a static `Java_` export. Both are called the same way, by class and Java signature:

```java
// a static native method, as Java calls it
String out = app.callJni("com/example/Native", "sign([BLjava/lang/String;I)Ljava/lang/String;", data, "key", 1);
// it stores the result to one of its arguments, which has it afterwards
byte[] key = new byte[64];
app.callJni("org/telegram/messenger/Utilities", "pbkdf2([B[B[BI)V", password, salt, key, iterations);
// an instance method, of an object with any value of Java that the JNI patches need
DvmObject<?> obj = vm.resolveClass("com/example/Checker").newObject(null);
boolean ok = obj.callJni("check(Ljava/lang/String;)Z", "abc");
```

- The arguments go by the signature: numbers, `boolean`, `String`, an array of a primitive type, a `String[]` or an `Object[]`, a `Map` or any other object of a class of Java, and a `DvmObject` for one of a class of the app or of Android, `null` for none.
- The result is that of Java for a primitive type, a `String` and an array of a primitive type. Any other object is a `DvmObject<?>`, whose `getValue()` is what the JNI patch made it with.
- What native code throws, or a JNI patch with `vm.throwException`, and nobody catches, is a `JniException` with the object in `getThrowable()`.

For a direct `ByteBuffer` pass a `DirectByteBuffer` (package `dvm.api`), whose value is a pointer to its memory in the emulator. A buffer that native code makes and returns is one too:

```java
DirectByteBuffer buffer = DirectByteBuffer.allocate(vm, data.length);
buffer.getValue().write(data);
app.callJni("com/example/Native", "encrypt(Ljava/nio/ByteBuffer;I)V", buffer, data.length);
byte[] result = buffer.getValue().getByteArray(0, buffer.capacity());
```

Not a JNI method:

```java
CallResult ret = app.call("foo_encrypt", "input", 5);       // exported by the library loaded last, or by one it needs
byte[] out = new byte[32];
int length = app.call(0x1f9ca8, data, data.length, out).intValue(); // by its offset; +1 for a Thumb function on 32-bit
String text = app.call(module, "foo_version").getString();  // of another library
```

- Arguments: numbers with the type they have in C (a `long` is 64 bits wide, a `double` goes where one goes), a `String` as a C string, a `byte[]` as a buffer that has afterwards what the function stored to it, a pointer, `null`. Strings and arrays are gone when the call returns: for memory that the target keeps, `MemoryBlock block = memory.malloc(size, true)`, and pass `block.getPointer()`.
- The result is asked for by its type: `intValue()`, `longValue()`, `doubleValue()`, `getPointer()`, `getString()` for a C string, `getBytes(length)`.

**A failed run throws at the call.** When a JNI method nobody handles or an invalid memory access ends it, `callJni` and `call` throw an `IllegalStateException` with the reason as its cause, and so does one in which the target calls `exit`. `app.loadLibrary` throws `Illegal JNI version: 0xffffffff, because JNI_OnLoad of libfoo.so failed: ...`, with a cause as well. The older calls, `callStaticJniMethodObject` and the others with the emulator as an argument, `module.callFunction` and `symbol.call`, only log a WARN and return -1 or `null`; `emulator.getFailure()` then has the exception, and is null when the call succeeded.

On every backend but KVM these calls also work inside a JNI patch or a hook callback, while native code runs: when the Java method the target calls is itself backed by a native method, call that one from the patch and return its result. The function that called keeps its registers and stack.

## JNI

**What is answered already.** An `AndroidApp` has an `AbstractJni` by default, so set one of your own only when a signature is missing. It answers:

- The **classes of Java** that do the same on a phone as on the PC, by calling them: `String`, `StringBuilder`, the wrappers of numbers, collections, `Pattern`, `UUID`, streams in memory, `MessageDigest`, `Mac`, `Cipher`, `Signature`, `KeyFactory`, `CertificateFactory`, `java.util.zip`, `java.nio` buffers, and `org.json` as Android has it. A method that throws leaves its exception pending, with a WARN. What the PC would answer in its own way is not among them.
- The **app**: `Context` with its package name, class loader, `ApplicationInfo`, `getFilesDir()` and the other directories, `PackageManager->getPackageInfo` with the APK's signatures and version, `ActivityThread->currentApplication`, `Class.forName` and `loadClass`. Its `SharedPreferences` are the files of the phone: put them in `data/data/<package name>/shared_prefs/<name>.xml` of the root directory, and what the target asks for comes from there.
- **Files**: `File`, `FileInputStream`, `FileOutputStream`, `FileReader`, `FileWriter` and `Context.openFileInput` see what native code sees: the IO resolvers, then the root directory. `GuestFile` is the same for code of the harness: `new GuestFile(emulator, path).openInput()`.
- The **assets and resources** of the APK and its splits: `AssetManager.open` and `list`, `Resources.getIdentifier`, `getString`, `getInteger`, `getBoolean`, `getColor`, `getStringArray`, `openRawResource`. Of the values for several languages it takes that of the PC: `Locale.setDefault(Locale.CHINA)` before the first call gives those of a Chinese phone. One that depends on the screen, or that is a resource of Android itself, throws with its number.
- The **phone**, from its system properties: `Build`, `Build$VERSION`, `android.os.SystemProperties`, `http.agent` and the other properties of Java. A property that `setPropertyProvider` changes is changed for them as well, so give the model of a phone there and not in a JNI patch.
- `System.currentTimeMillis`, `SystemClock`, `Process.myPid`, `Thread.currentThread`, `android.util.Base64`, `TextUtils.isEmpty`.

When the native code calls a method, reads a field or creates an object that nobody handles, the run fails like this:

```
WARN [com.github.unidbg.linux.ARM64SyscallHandler] ... handleInterrupt intno=2, NR=0, svcNumber=0x17a, PC=unidbg@0xfffe1134, LR=unidbg@0x7ffff0000, syscall=CallStaticObjectMethod
java.lang.UnsupportedOperationException: android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;
	...
	at com.github.unidbg.linux.android.dvm.AbstractJni.callStaticObjectMethod(AbstractJni.java:157)
	...
Exception in thread "main" java.lang.IllegalStateException: com.example.Sign->sign(Landroid/content/Context;)Ljava/lang/String; failed: java.lang.UnsupportedOperationException: android/provider/Settings$Secure->getString(...)
```

- The **message** is the signature to handle: `class->method(args)return` for a method, `class->field:type` for a field. After it there may be more: the argument that is not known, or the exception of the PC for an algorithm that it does not have.
- The **first `AbstractJni` frame** is the method to override. The JNI function the native code used decides it: `CallStaticObjectMethod` arrives at `callStaticObjectMethod(..., VarArg)`, `CallStaticObjectMethodV` and `CallStaticObjectMethodA` at `callStaticObjectMethodV(..., VaList)`. Override the one in the trace, with the `String signature` parameter (the `DvmMethod` overloads delegate to it).
- `syscall=` in the WARN names the JNI function the native code called (`syscall=CallStaticObjectMethod`).
- `vm.setVerbose(true)` prints a JNI call after it succeeded, so the failing call is in the exception, not in the verbose log.
- In `JNI_OnLoad` the **last exception** is `Illegal JNI version: 0xffffffff, because JNI_OnLoad of libfoo.so failed: ...`, only the consequence, with the first one as its cause. Without a cause the library itself returned -1.

The patch, with the value the phone gives:

```java
@Override
public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
    switch (signature) {
        case "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;": {
            String name = (String) varArg.getObjectArg(1).getValue();
            if ("android_id".equals(name)) {
                return new StringObject(vm, "3f1c8b0a9d7e2456"); // adb shell settings get secure android_id
            }
            break;
        }
    }
    return super.callStaticObjectMethod(vm, dvmClass, signature, varArg);
}
```

Each case handles exactly the arguments seen, and everything else falls through to `super`, which throws with the signature: an unseen name is a new question for the device, not a default. An answer of your own also comes before a built-in one.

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
- An object of a class of Java: `ProxyDvmObject.createObject(vm, new HashMap<>())`. What native code then calls on it, and on what is in it, is answered already.
- A `java.lang.reflect.Method`, `Constructor` or `Field` of an app or Android class, which native code turns into an id with `FromReflectedMethod` / `FromReflectedField`: `vm.resolveClass("android/content/Context").newReflectedMethod("getSharedPreferencesPath", "(Ljava/lang/String;)Ljava/io/File;", false)` (`"<init>"` for a constructor, `true` for a static one), `newReflectedField("sCache", "Ljava/util/Map;", true)`. The call through that id then arrives with the signature of the class. The object that `ToReflectedMethod` or `ToReflectedField` gives native code is such a one: its value is the `DvmMethod` or `DvmField`, whose `getSignature()` tells the member when a call on the object (`java/lang/reflect/Method->invoke(...)`) arrives.
- Primitives are returned as they are; `boolean` as `true` / `false`.

Class hierarchy: a method or field is found by its id, so a call through an interface or a base class (`java/util/Map->put` on a `HashMap`) reaches the `Jni` callback with the class the native code got the id from. A WARN tells when the class of the object is not known to be one: `IsInstanceOf` and `GetSuperclass` answer from what is declared, so declare the relation, `vm.resolveClass("java/util/HashMap", vm.resolveClass("java/util/Map"))`, also after the class was used. The first class after the name is the superclass, the rest are interfaces. When the WARN says the object is the class itself, the harness returned `vm.resolveClass("X")` where an object belongs: return `vm.resolveClass("X").newObject(value)`.

A class the device does not have (an Xposed or Frida class the target probes for with `FindClass`): `vm.addNotFoundClass("de/robv/android/xposed/XposedBridge")` makes `FindClass` fail with `NoClassDefFoundError`, as on a clean phone. For a method or field that the class does not have on the device, override `acceptMethod` or `acceptField` and return `false` for its signature: the id is `NULL`, with a `NoSuchMethodError` or `NoSuchFieldError` pending.

Do not use `FallbackJni`: it answers every call nobody handles with `0`, `false` or `null`, which is the placeholder the rules forbid.

**Classes of the app in Java.** `ProxyClassFactory` runs calls into classes on the harness classpath, which you write under the names that the app has, and hands what it cannot find to the fallback JNI:

```java
ProxyClassFactory factory = new ProxyClassFactory();
factory.setFallbackJni(this);
vm.setDvmClassFactory(factory);
```

With a factory, `vm.setJni` is not asked for the classes it creates, so pass your JNI as the fallback. For the classes of Java it asks the **PC**, also for what a phone has values of its own for: `System.getProperty`, `Locale`, `TimeZone`. Without one of your classes in it, the built-in answers are the better ones.

**The real classes of the app.** When the target calls so many methods of the app that writing each one is hopeless, or when the algorithm is in Java, `ArtApp` of the module `unidbg-art` runs the dex files of the APK with the real runtime of Android 16. 64-bit libraries only, not with KVM, and the first use downloads 444 MB after the user agreed to that. The README has its API under "Android, with the Java code of the app". Patches are other ones there: `Nobody answers for the system, see ArtApp.answer: <interface>-><method> with [...]` in the log names what `app.answer` has to give, from a sample of the device like any other patch, and `app.replace` takes the place of a method, as a script of Frida does with `Java.use` ([below](#the-same-script-of-frida-on-the-device-and-here)). When the user has a module for Xposed or LSPosed that does it already, `app.loadXposedModule(file)` before `app.getApplication()` runs that.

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
app.call(0x1f9ca8, vm.getJNIEnv(), vm.addLocalObject(obj), vm.addLocalObject(new StringObject(vm, "input")));
```

When that function is a JNI method, one that the library registers elsewhere or later, bind it to a class instead: the arguments and the result go by the signature, and the references end with the call.

```java
DvmClass cls = vm.resolveClass("com/example/Native");
cls.registerNative("sign", "(Ljava/lang/String;)Ljava/lang/String;", UnidbgPointer.pointer(emulator, module.base + 0x1f9ca8)); // +1 for Thumb
String out = cls.callJni("sign(Ljava/lang/String;)Ljava/lang/String;", "input");
```

## Files

With `app.setVerbose(true)` every open is printed:

```
File opened '/proc/stat' with oflags=0x80000 from RX@0x12a42854[libc.so]0x22854
File opened '/proc/self/status' with oflags=0x0 errno is 2 from RX@0x12a42854[libc.so]0x22854
```

`from` is where the syscall was made: inside libc for an ordinary `open`, the target's own offset when it makes the syscall itself. To find which code of the target opened a file, set a breakpoint on that libc address and look at the call stack (`bt`). `errno is 2` is a file the target looked for and did not get. Whether it matters depends on what the target does next: a root check that expects `/system/xbin/su` to be missing is satisfied by errno 2.

Answer files with an `IOResolver`, registered before the target is loaded:

```java
public class FooHarness extends AbstractJni implements IOResolver<AndroidFileIO> {
    // in the constructor: app.addIOResolver(this);

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String pathname, int oflags) {
        switch (pathname) {
            case "/proc/sys/kernel/random/boot_id": // cat of it on the device
                return FileResult.success(new ByteArrayFileIO(oflags, pathname, "8c4e1f0a-5d2b-4b8e-9a43-0c6b7f1d2e35\n".getBytes(StandardCharsets.UTF_8)));
            case "/data/app/com.example.app-Zx1oT3bW2jXwJQ8rZ0u1Aw==/base.apk": // a path that the harness answered itself, the real APK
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
- Instead of code, a device file can be placed under the root directory at the same path: `proc/sys/kernel/random/boot_id` in it answers `/proc/sys/kernel/random/boot_id`. Files the target writes land there too.
- `stat` gives a file the permissions `0644`, a directory `0755`, the owner that it has on a device (the app for what is below `/data/data`, else mostly root), and the times of the host file. When the target checks others, set them before it runs: `((LinuxFileSystem) emulator.getFileSystem()).getInode(file).setMode(0600)`, `setOwner(10123, 10123)`, `setTimes(null, FileTime.fromMillis(...))`, with the host file, or the path as a string for a `ByteArrayFileIO`.

Common files and how to answer them:

| Path | Read for | Answer |
|---|---|---|
| `/proc/self/cmdline` | the process name | answered with the name of the process, which is the package name unless `setProcessName` gives another |
| `/proc/self/status`, `stat`, `statm`, `limits`, `environ`, and the same in `/proc/self/task/<tid>` | `TracerPid` (debugger check), the user, the size of the memory, the signals | answered in the format of the kernel by what the process has here: `TracerPid` is 0, `Uid` and `Groups` those of the app. A file under the root directory comes first |
| `/proc/self/maps` | loaded libraries (Frida, Xposed), the APK path | by default unidbg lists the memory of the guest as the kernel does: the segments of the libraries with their offsets and inodes, mapped files, `[heap]`, `[stack]` and named memory. Only an `IOResolver` takes its place, a file under the root directory is not used. When the target looks for one line (its APK, a library), answer with only the lines it reads; a real `maps` file names addresses that do not exist here, and a target that reads them crashes |
| `/data/app/<package>-1/base.apk` | signature and integrity checks | answered with the APK that was opened. For another path, one that your JNI gave the target, the real APK at the exact path from the log |
| `/proc/sys/kernel/random/boot_id`, `/sys/devices/system/cpu/...` | device fingerprint | the device's file |
| `/proc/version`, and `uname`, which gives the release and the version from it | the version of the kernel | the device's file. By default it is that of a Nexus 5X with Android 6.0, a Nexus 5 with 4.4 or the emulator with 16, by the libraries |
| `/proc/net/tcp`, `/proc/net/unix` | proxies, Frida's port | leave unanswered: newer Android denies them to apps |

## System properties

`__system_property_get` reads the properties of the bundled Android image, which with SDK level 36 is that of the emulator in the Android SDK (`ro.product.model` is `Android SDK built for arm64`). Answer the target's properties with the device's:

```java
app.setPropertyProvider(key -> {                // before the target is loaded
    System.out.println("property " + key);      // every property the target asks for
    switch (key) {
        case "ro.build.version.sdk": return "33";   // adb shell getprop ro.build.version.sdk
        case "ro.product.model": return "Pixel 7";  // adb shell getprop ro.product.model
    }
    return null; // not handled: the bundled value
});
```

The other ways to read a property (`__system_property_find` with `__system_property_read` or `__system_property_read_callback`) give these values too. Values longer than 91 bytes are refused, except with SDK level 36, where `__system_property_read_callback` gives them, as on a device. `adb shell getprop` lists all of the device's.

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

`popen`, `system`, and `vfork` with `execve` start a program, of which there is none in unidbg. The WARN `The guest starts a program, which fails with ENOENT unless a ProgramRunner runs it` tells which, once for each program: `args=[sh, -c, getprop ro.serialno]` is the command of a `popen`. Give what it prints on the device (`adb shell`):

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

`fork`, `vfork` and `clone` make a real child: with memory, registers, descriptors, signal handlers and threads of its own, that runs in turn with its parent, also after the function has returned to Java and called again. `wait4`, `kill` and `SIGCHLD` work between them. Only the first process returns to Java: when a child leaves the function that Java has called, the log warns `A child returns to Java` and the child ends. A child that watches its parent does no harm; to do without it override `fork` in a syscall handler of your own (next section) and return -1.

## Syscalls

A syscall unidbg does not implement fails with `ENOSYS`, as with a kernel that does not have it, and the target goes on. A WARN has its name, its number (arm64 and arm differ), what the target gave it, and in `LR` the code that made it:

```
WARN [com.github.unidbg.linux.AndroidSyscallHandler] (AndroidSyscallHandler:...) - The system call userfaultfd is not implemented and fails with ENOSYS: NR=282, arguments=[0x800, 0x0, 0x0, 0x0, 0x0, 0x0], LR=RX@0x40000770[libfoo.so]0x770
```

Other WARNs of this kind: a call that is for the whole system, such as `mount` or `sethostname`, "fails with EPERM, as for an app", and one that is given an address without memory "fails with EFAULT", which some libraries do on purpose to find out what is mapped.

A WARN `handleInterrupt ...` with a non-zero `svcNumber` is not a syscall but one of unidbg's own trampolines, such as a JNI call: read the exception that follows it.

Handle a syscall that is missing in a syscall handler of your own, and give it to the builder:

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

AndroidApp app = AndroidApp.builder(new File("app.apk")).setSyscallHandler(FooSyscallHandler::new).open();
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

`getauxval(AT_HWCAP)` and `/proc/self/auxv` tell of the same features, on arm32 of those of an ARMv7 CPU with NEON. The rest of that vector is there as well: the ids, `AT_PLATFORM`, `AT_EXECFN`, and for a program where it is (`AT_PHDR`, `AT_ENTRY`). A crypto library picks its code by them: OpenSSL and BoringSSL run AES with the `aese` instruction instead of their tables. Override `getHwcap(backend)` and `getHwcap2()` in the handler for another device, or return 0 from `getHwcap` to have a library use the code for any CPU, which is easier to trace. `/proc/cpuinfo` is not there: give the one of the device with an `IOResolver`.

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

The threads that the target starts (`pthread_create`) run, and a `read`, `recv`, `accept`, `poll`, `select` or `epoll_wait` that waits lets the others run. To keep a thread from running that the result does not need, hook the function that starts it.

Threads run one at a time: until the one that runs waits, or has run for 100 ms, in one call of Java or in many, while others want to. A target that spins until another thread has done something thus goes on, but slowly: `emulator.getThreadDispatcher().setTimeSlice(5, TimeUnit.MILLISECONDS)` makes the turns shorter. `setTimeSlice(0, TimeUnit.MILLISECONDS)` has threads and the signals of timers wait for a system call, for a run to be the same each time.

A timer of the target (`setitimer`, `alarm`, `timer_create`) sends its signal while the target runs, spinning or not, as on a device. The function of a `SIGEV_THREAD` timer runs in a thread. When a timer only checks for a debugger or reports to a server, override `setitimer(emulator)` or `timer_settime(emulator)` in the handler to return 0: it then never expires.

## Virtual modules

Some system libraries are provided in Java rather than loaded: `libandroid.so` (`AndroidModule`, the asset manager), `libjnigraphics.so` (`JniGraphics`, bitmaps) and `libmediandk.so` (`MediaNdkModule`, `AMediaDrm`). An `AndroidApp` has the first two. The others, or all of them in a harness that makes its emulator with `AndroidEmulatorBuilder`, are registered before the target is loaded:

```java
new MediaNdkModule(emulator, vm).register(emulator.getMemory());
```

## The same script of Frida on the device and here

What a script of Frida prints on the device can be compared with what it prints here, function by function. It runs in the emulated process, with 64-bit code and the libraries of Android 16:

```java
app.loadFrida(new File("trace.js"));   // before load(), so that hooks in Process.attachModuleObserver come before the initializers
app.load();
```

Hook the native functions of the target by their offsets, log their arguments and results on both sides, and follow the first difference. An `AndroidApp` has no classes of Java, so `Java.available` is `false` in the script: keep the hooks of Java in a script of their own, or use `ArtApp` of `unidbg-art`, where `Java.perform` and `Java.use` work on the real classes, with Frida 17. Call `loadFrida` there before `getApplication()` and the first method of the app. The latest Frida is downloaded; `app.setFridaVersion("16.7.19")` takes the one that the device runs, for a script that depends on it. `app.listenFrida(27042)` waits for a tool instead, `frida -H 127.0.0.1:27042 -f re.frida.Gadget -l trace.js`, and `app.serveFrida()` has the process answer it between the calls. For a trace of the instructions `emulator.traceCode` and `traceKtr` are faster than `Stalker`.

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
