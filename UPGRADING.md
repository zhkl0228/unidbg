# Upgrading from 0.9.9 to 1.0.0

Most harnesses need no change, or that of a line: of the 59 source files with examples and tests that came with 0.9.9, 41 compile as they are, and 8 more without the line that calls `setEnableThreadDispatcher`. What a harness implements or overrides itself, such as files and system calls, has changed more. And some of what compiles as before behaves differently, mostly because it does now what a device does: read [that part](#what-behaves-differently) when a harness gives another result.

**Before you upgrade, put `@Override` on every method that you override.** Without it a method whose parameters have changed, such as `lseek(int, int)` of a file, still compiles, and nothing calls it any more.

## What no longer compiles

### In any harness

| 0.9.9 | 1.0.0 |
|---|---|
| The dependencies `unidbg-unicorn2` and `com.github.zhkl0228:unicorn` | Remove them. unicorn2 is a part of `unidbg-api` and the default backend. `Unicorn2Factory`, `unicorn.ArmConst` and `unicorn.Arm64Const` are where they were. |
| `emulator.getSyscallHandler().setEnableThreadDispatcher(true)`, `isThreadDispatcherEnabled()` | Remove the call. The threads that the target starts always run. To keep one from running, hook the function that starts it, or `pthread_create`. |
| `backend.registerEmuCountHook(n)` | Remove it. Threads take turns every 100 ms by themselves; `emulator.getThreadDispatcher().setTimeSlice(time, unit)` changes that. |
| `emulator.getPageAlign()`, `backend.getPageSize()`, `ARMEmulator.PAGE_ALIGN` | `emulator.getPageSize()` |
| `DebuggerType.ANDROID_SERVER_V7` | `ANDROID_SERVER_V9_5` for IDA 9.5, `ANDROID_SERVER_V9_1` for IDA 9.1 to 9.4. Older versions are not served any more. |
| `LinuxModule.virtualBase` | `getBaseHeader()` |
| `emulator.getFileSystem().createWorkDir()` | `new File(emulator.getFileSystem().getRootDir(), "unidbg_work")` |
| `module.unload(backend)` | Remove it. `dlclose` unmaps a library. |

### iOS

| 0.9.9 | 1.0.0 |
|---|---|
| `new DarwinResolver().setOverride()`, `loader.useOverrideResolver()` | Remove the calls. 64-bit programs always have the newer libraries. |
| `chmod`, `chown`, `chflags`, `getxattr`, `setxattr`, `listxattr` and `removexattr` of `DarwinFileIO` | The file system keeps the attributes: `((DarwinFileSystem) emulator.getFileSystem()).getInode(path)` |
| `getattrlist(AttrList, Pointer, int)` and `setattrlist` of `DarwinFileIO` | The emulator is a new first parameter. |
| `HookLoader.hookDispatchAsync` | Remove it: blocks run as on a device. To drop one, hook the function that sends it. |

### Files and sockets of your own

These are the methods that a class overrides which extends `SimpleFileIO`, `ByteArrayFileIO` and the like. Offsets have 64 bits now.

| 0.9.9 | 1.0.0 |
|---|---|
| `int lseek(int offset, int whence)`, `llseek` | `long lseek(long offset, int whence)`, for both |
| `int ftruncate(int length)` | `int ftruncate(long length)` |
| `byte[] getMmapData(long addr, int offset, int length)` | `byte[] getMmapData(long addr, long offset, int length)` |
| `LocalUdpSocket` with a `UdpHandler`, `connect(String)` of `LocalAndroidUdpSocket` | `LocalSocket`, whose `findService(path)` gives a `Service`. `LocalSocketIO.resolveHandler(path)` is as before. |
| `getTcpNoDelay()` of a socket | Remove it. |
| `void unlink`, `void rmdir` and `boolean mkdir` of a `FileSystem` | They return 0 or the negative errno. |

### System calls of your own

| 0.9.9 | 1.0.0 |
|---|---|
| `clock_gettime(Backend, Emulator)` of the 32-bit handler | `clock_gettime(Emulator)`, as in 64-bit code |
| `gettimeofday64(Pointer, Pointer)` | Override `currentTimeMillis()`, which all calls for the date use. |
| `fallocate(Emulator)` | Override `fallocate(int mode, long offset, long length)` of the file. |
| On iOS: `kqueue`, `kevent64`, `guarded_kqueue_np`, `psynch_cvbroad`, `semwait_signal`, `readlink`, `fchmod`, `getfsstat64(Emulator, int)` and `handleIndirect`, which are gone, and `kill`, `pthread_kill`, `pthread_sigmask`, `sigprocmask`, `sigpending`, `sigwait` and `statfs64`, which are final | They are implemented. To answer one yourself, override `hook(Backend, int, int, Object)` and call `super.hook` for the others. |

A handler that calls `emulator.getMemory().setErrno(errno)` and returns -1 works as before.

### JNI

- A class that implements `Jni` lacks 54 methods: have it extend `AbstractJni`, or `FallbackJni`, which answers what is missing with 0 or null and logs it.
- An implementation of `Apk` or `PrimitiveArray` lacks a few methods, too.
- `DvmObject.hashCode()` still is what to pass to a native function for an object, but no longer the `hashCode()` of Java.

### Debug servers and backends

- `DebugServer.DEFAULT_PORT` is a constant of each server: `GdbStub`, `LldbServer` and `AndroidServer`.
- An implementation of `Backend`, `Emulator`, `Memory`, `SyscallHandler` or `ThreadDispatcher` has new methods to implement, and `Memory.mmap2`, `munmap` and `mprotect` take `long`.
- `McpServer` has its queue of events to itself. `McpToolkit` and `McpTool` are as before.

## What behaves differently

### Everywhere

- **The files of the guest are in `~/.unidbg/rootfs`**, not in `target/rootfs` of the project. What is there is not moved: copy it, or name the directory with `setRootDir`. `-Dunidbg.home=target/unidbg` moves everything for one project.
- **A call from a second thread throws** while the first one still runs, as they would share the registers and the stack. Synchronize the calls, or give each thread an emulator.
- **Threads run**, also in a harness that has never called `setEnableThreadDispatcher(true)`, where the ones that the target started did nothing before. They take turns, also while they only calculate. A target whose thread reports to a server or looks for a debugger does so now: hook the function that starts it if the result does not need it.
- **`emulator.getFailure()`** has the exception when a call into the guest failed. The call still returns -1 or null.
- **A fault goes to the handler of the guest** when it has set one for `SIGSEGV`, `SIGBUS`, `SIGILL` or `SIGTRAP`. Before, the call ended there.
- **dynarmic checks the permissions of memory**: a write to a page that is read-only, and code in one that is not executable, throw as on unicorn2. An instruction that it does not know throws a `DynarmicException` instead of ending Java.
- **A breakpoint stays** until it is removed, and its callback is called each time, on dynarmic and KVM as well.
- **The gdb stub listens on port 1234**, where it was 23946. The server for IDA has kept 23946.
- A line of an instruction trace has the addresses of the memory that it accesses at its end. A program that reads traces may have to skip that.
- KVM needs neither a kernel module nor a patched kernel any more.

### Android

- **`AbstractJni` answers much more**: strings, collections, digests, ciphers, `Context`, `PackageManager`, files, assets, `Build`. So `super.callObjectMethodV(...)` can give a value where it threw an `UnsupportedOperationException`. What you override still comes first; `vm.setVerbose(true)` shows what is asked.
- **`jobject`, `jmethodID` and `jfieldID` are what they are on a device**: references with an index and a serial, and addresses of structures. Local references end with the native method that got them, those of a thread with the thread.
- **Libraries are told of the CPU by `AT_HWCAP`**, so `libcrypto.so`, for one, takes its code with instructions for AES and SHA. When a hook in the code for any CPU is not reached any more, override `getHwcap(Backend)` to return 0. The ID registers are those of a Cortex-A53.
- **Failed system calls give the errno of Linux.** It was 1 for most of them. `unlink`, `mkdir`, `rmdir`, `rename`, `chmod` and `chown` do what they say, or fail.
- **A shared mapping is written to its file**, so what a library such as MMKV keeps is there in the next run.
- **`fork`, `vfork` and `clone` make a child that runs** beside its parent, with memory and files of its own. `fork` failed with `ENOSYS` before. A target whose child watches it or looks for a debugger has that child now: override `fork` of the syscall handler to return -1 if the result does not need it. A program that the child starts with `execve` is not found without a `ProgramRunner`.
- **Sockets wait, or fail with `EAGAIN` or `EINPROGRESS`**, as on Linux. A local socket that nobody serves fails with `ENOENT` or `ECONNREFUSED`.
- **`/proc/self/maps` has the files behind the memory.** A file below the root directory does not take its place any more, as it cannot tell what is loaded: use an `IOResolver`.
- `dlopen` in native code calls the init functions in the order of the linker, those of the needed libraries first, and an `InitFunctionListener` is told of them.

### iOS

- **32-bit programs are hardly usable**: the Objective-C runtime is there for arm64 only. Use 64-bit ones.
- **The Objective-C runtime is that of iOS 15.4**, and the libraries of Swift are new ones, so an offset to hook in them is another one.
- **The system says that it is iOS 7.1.2**, also for `@available`, which was true for any version. `loader.setSystemVersion("16.6")`, before the target is loaded, changes that.
- **`CFNetwork`, `Security` and `SystemConfiguration` are the real ones**: `NSURLSession` connects to the server, and the keychain is a file of the root directory. What the former stand-in had stored in it is not taken over.
- **The device is an iPhone 5s**, with its answers for `sysctl` and `MobileGestalt`, and has the interfaces `lo0` and `en0`, not those of the host. `getNetworkInterfaces()` of the syscall handler gives others.
- The initializers and `+load` methods of an IPA run after `EmulatorConfigurator.onExecutableLoaded`, which can hook what they call.
- When the target calls `abort`, the debugger still comes up, but the call returns -1 after it, where it returned 0, and `emulator.getFailure()` has the reason. `exit` still ends Java. With `setExitEndsCall(true)` of the syscall handler both only end the call.

## What is shorter now

`AndroidApp.open(file)` and `DarwinApp.open(file)` do what the first lines of a harness were for, and `app.call`, `app.callJni` and `app.callObjc` take and return values of Java. The [README](README.md#quick-start) shows them. For 64-bit code `AndroidApp` takes the system libraries of Android 16: `setSdk(23)` of its builder has those of `new AndroidResolver(23)`. The classes that they put together stay, so a harness does not have to be rewritten.
