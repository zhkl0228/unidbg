# TODO

What is known to be missing, or to differ from a real device, by module. Checked in the code when it was written down:
take out what gets done, and add what a change leaves open.

## unidbg-api

- Frida (`AbstractApp.loadFrida` and `listenFrida`) works with 64-bit code of Android and the libraries of Android 16, on iOS and on
  macOS, and with the classes of an `ArtApp`. For the libraries of Android 6.0, 32-bit code among them, the linker of that version
  would have to be there: the gadget reads its list of libraries. `frida-server` attaches to other processes, which there are none
  of.
- A hardware watchpoint of the guest for loads and stores takes two of the CPU with the hypervisor and KVM backends, one for each
  hook. With the third of them `ptrace` fails with `ENOSPC`, and `thread_set_state` with `KERN_NO_SPACE`, where a device has 4. The
  single step of `thread_set_state`, `MDSCR_SS`, fails with `KERN_INVALID_ARGUMENT`.
- A handler that `emulateSignal` runs gets no context and has a stack of its own.
- A handler of a signal that goes on with a stack of its own above the one that it interrupted, and is preempted there, is
  taken for one that has left by `siglongjmp`.
- A file of the guest has the same name on the host. One that is not ASCII ends the call of the function with an exception of
  Java on a Linux host whose locale is not UTF-8, as in many containers. `LC_ALL` with a UTF-8 locale that the host has avoids
  that.
- What the guest stores to a file of the host that it mapped with `MAP_SHARED` gets into the file with the next call that reads,
  writes or maps the file, with `msync` and `munmap`, and when the emulator is closed. The other mappings of the file have it from
  then on too, so two threads that use two mappings of one file without such a call do not see what the other stores. The mappings
  of a file in memory, as that of `memfd_create`, have the same memory at once.
- A file that the guest maps is copied, which takes about 70 ms and 200 MB of memory for one of 200 MB. `mem_map_file` of the
  backends, which maps the shared cache of a firmware, would take neither. But who shortens or overwrites the file on the host
  meanwhile, as for a new version of the APK of a service that runs, ends the JVM with `SIGBUS` then.

## unidbg-android

### System calls

- `clock_gettime` fails with `EINVAL` for the clock of a file, and `clock_nanosleep` with `EOPNOTSUPP` for one that counts the
  time a thread runs, where Linux has both.
- `epoll_ctl` throws with events like `EPOLLEXCLUSIVE`, and with `EPOLLET` for a file that is not a pipe, a socket or one
  of `eventfd`, `timerfd` and `signalfd`. `EPOLLPRI` is accepted and never reported.
- `select` and `pselect6` report nothing for `exceptfds`: there is no out-of-band data.
- `mknod` makes no devices and fails with `EPERM` for them. What it makes as a named pipe or as a socket is an empty file on the
  host, and is only that for the next emulator.
- Calls that are not implemented fail with `ENOSYS`: `splice`, `tee` and `vmsplice`, for which programs have another way, those of
  message queues and `io_uring`, and `pidfd_open` and `openat2`, among others.
- `seccomp` fails with `EINVAL` for `SECCOMP_FILTER_FLAG_NEW_LISTENER`. A filter that ends the thread or the process with a call
  ends the call of the function with an exception. What a call does here in Java, like `dlopen`, passes no filter.
- A thread that waits with `futex` goes on when the word has another value, also when nobody wakes it. Priorities mean nothing
  for the locks of `FUTEX_LOCK_PI`, and the operations of `FUTEX_WAIT_REQUEUE_PI` fail with `ENOSYS`.
- What `prctl` keeps, such as `PR_SET_PDEATHSIG` and `PR_SET_KEEPCAPS`, has no effect.
- The filter for system calls that an app has since Android 8 lets all of them pass, where the one of a device ends the
  process with `SIGSYS` for those that the C library does not make.
- `mremap` fails with `EINVAL` for the flag `MREMAP_DONTUNMAP` when the memory is shared or that of a file, and with `ENOMEM`
  when a mapping of a file is to grow where it is.
- `inotify` tells of what the guest does with a file, but not of a library that is loaded, nor of what the host does.
- When the guest deletes its working directory, `open(".")` fails, and a file that it makes there makes the directory again.
- The permissions, the owner, the extended attributes and the number (`st_ino`) that a file has for the guest last as long as
  the emulator. The file on the host keeps its own permissions, and the guest may read and write every file whatever they are,
  also as the user of an app.
- `mkdir`, `rename` and `open` with `O_CREAT` make the parents of the path too, where a device fails with `ENOENT`: the
  root directory does not have all the directories that a device has.
- `fallocate` only makes a file longer. The other modes, such as `FALLOC_FL_PUNCH_HOLE`, fail with `EOPNOTSUPP`.
- In `/proc/self/stat`, `statm` and `status` all memory that the guest can access counts as resident, `VmPeak` and `VmHWM` are
  what there is now, and the counters of page faults and of switches between threads are 0.
- `/proc/self/maps` has no `[vdso]`, nor what ART maps, and with the libraries before Android 16 no linker, as they are not
  there.
- The link in `/proc/self/fd` leads to one of the names of a file that has several, not always to that it was opened with.
- On Windows a directory cannot be renamed while the guest has a file in it open, `rename` throws then.
- The stack of a signal handler has no frame record and no trampoline with `rt_sigreturn`, so an unwinder ends at the handler.
  `sigaltstack` fails with `EINVAL` for `SS_AUTODISARM`, and the log warns of it.
- In 32-bit code the undefined instructions that Linux takes for breakpoints (`e7f001f0`, `de01`, `f7f0a000`) send `SIGILL`
  instead of `SIGTRAP`.
- `execve` starts no program of the guest: a `ProgramRunner` stands in for it, in a child only, and without one it fails with
  `ENOENT`.
- `clone` gives a child that is no thread copies of what `CLONE_FILES`, `CLONE_FS` and `CLONE_SIGHAND` have it share, and the log
  warns of it. A signal that stops a process does not stop a child either. Of the calls about another process `kill`, `waitid`,
  those of groups and sessions, and its files in `/proc` work: `process_vm_readv` and those of the scheduler fail with `ESRCH`.
- A program that a `ProgramRunner` runs has ended before the parent goes on, so it gets no input that the parent writes
  later, as with `popen` for writing.

### Pipes and sockets

- `setsockopt` does nothing for the options that let a UDP socket receive what single senders send to a multicast group, such
  as `IP_ADD_SOURCE_MEMBERSHIP`, and the log warns of it.
- `socket` fails for a raw one (`EPERM`), and for one of `IPPROTO_ICMP` or of netlink other than `NETLINK_ROUTE` (`EACCES`).
- Netlink only knows the links and their IPv4 addresses, of which nothing ever changes. Other requests, such as
  `RTM_GETROUTE`, fail with `EOPNOTSUPP`, and the log warns of it.
- Only local sockets take control data, and give any: `sendmsg` throws with that for a packet, like `IP_PKTINFO`.
- A socket that is sent over itself, or two that are sent over each other, stay open when the guest closes them. The kernel
  finds them.
- Most options of a socket are only kept: of those that change what happens the host gets `SO_KEEPALIVE`, `SO_REUSEADDR`,
  `SO_SNDBUF`, `SO_RCVBUF`, `SO_BROADCAST`, `SO_LINGER` and `TCP_NODELAY`. `getsockopt` fails with `ENOPROTOOPT` for those
  that it does not know, and the log warns of it. Of what `TCP_INFO` gives only the state is that of the connection.
- The requests about wireless networks, such as `SIOCGIWAP`, are not implemented.
- `send` throws with `MSG_OOB` and `MSG_FASTOPEN` for TCP.
- When the other side has ended a TCP connection and then resets it, only the next write tells: `poll` and `epoll_wait`
  do not report `EPOLLERR` and `EPOLLHUP` before.
- A TCP socket that listens loses its port with `shutdown`, so another `listen` takes a free one.

### JNI

- `DestroyJavaVM` is not implemented.
- An array of objects that `ProxyClassFactory` or the classes of Java behind `AbstractJni` give is a copy: what native code
  stores to it does not get into that of the host.
- `MonitorEnter` keeps out the threads of the guest only, not code of a harness that has the object `synchronized`.
- The memory of `ByteBuffer.allocateDirect` stays allocated until the emulator is closed, also when no reference to the
  buffer is left.
- With `ProxyClassFactory`, `ByteBuffer.allocateDirect` gives a buffer of the host, whose memory native code cannot reach:
  `GetDirectBufferAddress` logs a warning and returns `NULL`.
- The classes of Java that `AbstractJni` calls are those of the host. Where they differ from a phone: `HashMap` and `HashSet`
  of Android before 7.0 have another order, `Deflater` compresses with the zlib of the host, whose output can have other bytes,
  and a cipher of `RSA` without padding keeps the zeros in front of what it decrypts.
  A `JSONObject` has its names in the order they were put, as since Android 5.0: before that it was that of its `HashMap`.
- `Resources` has no answer for a value that depends on the screen, a dimension, a text with a style or with arguments, plurals,
  XML, and what is a resource of Android itself. `AssetManager` has none for `openFd`, and `list("")` misses the directories
  that Android has there itself. A `ZipFile`, a `JarFile` and a `RandomAccessFile` do not open a file of the guest.

### Loading

- `dlopen` succeeds when a library that is needed is missing, or a symbol: the log tells, and the call of the symbol fails.
- The namespaces of the linker since Android 7 are not there: every library sees every other, and the namespace that
  `android_dlopen_ext` gets does not count. Its flags about the memory of the relocations (`ANDROID_DLEXT_WRITE_RELRO`,
  `ANDROID_DLEXT_USE_RELRO`) have no effect, and the log warns of it.
- The linker of Android 16 is in memory with its list of libraries, for those who read it, but the libraries are loaded in Java:
  a hook of its functions that load one, such as `do_dlopen` or `call_constructors`, is never called.
- With the libraries before Android 16 the auxiliary vector does not tell where the linker is (`AT_BASE`), and for an app not
  where its program is (`AT_PHDR`, `AT_ENTRY`): neither of them is in memory.
- With the libraries of Android 16 (`AndroidResolver(36)`), which are for 64-bit code only: their properties are those of
  the emulator of the Android SDK, and there are no system libraries of the versions between 6.0 and 16.

### A module that runs the Java code of an app

Looked into in December 2026: the real ART of Android 16 runs in the emulator, so a module that loads an APK and runs its
dex files with the libraries of `sdk36` is possible. `unidbg-art` has the steps below: `ArtApp` runs classes of an app with a
`Context`. It takes the place of `DalvikVM` with its `Jni`: the classes of the app and those of Java are real, and so are
references, exceptions and the garbage collector. An interpreter for dex in Java, or
a translation to classes of the host, would need another model of each of these, and packers and hook frameworks look into
the structures of ART itself.

What was tried, with the modules `com.android.art`, `com.android.i18n`, `com.android.conscrypt` and `com.android.tzdata`, and
`/system/framework` of the image `arm64-v8a-36_r02` of the Android SDK in the root directory:

- `dalvikvm64 -Xusejit:false -cp hello.dex Hello` prints what it should: strings, collections, lambdas, `MessageDigest` with the
  provider of Conscrypt, threads, a `NullPointerException` that comes from a fault, `System.gc()`. From the start of Java to its
  end that takes 1.7 s with dynarmic and 5.5 s with unicorn2.
- `System.load` of a library of the app calls its `JNI_OnLoad` with the `JNIEnv` of ART, and calls go both ways.
- With the jars of the framework classes such as `android.util.Base64`, `TextUtils` and `Bundle` work. `libandroid_runtime.so`
  loads with all 246 libraries it needs (83 MB), and its `registerFrameworkNatives` registers the native methods of the framework.

What it takes, about in this order:

1. Done: the files. `SystemImage.ANDROID_16.getFiles()` takes them from the image, of which it downloads 444 MB, and keeps 741 MB
   below `~/.unidbg/firmware`, like a `Firmware` of iOS.
2. Done: the loader, with the namespaces of the linker (`android_create_namespace` and the others of `libdl_android.so`) for the
   libraries of apps. Those of the system are all in one namespace, where a device has one for each module, so of two libraries
   with the same name in two modules only the first one is there.
3. Done: the boot image, the classes of the system with their compiled code. It is for the garbage collector CMC, which wants
   `userfaultfd` to work while the threads run. Without that all of them wait, which is as well here. The JIT compiles the methods
   of the app that run often. It puts none into those that call it, or a replaced method would still run there: a loop with
   1,000,000 calls takes 5.5 ms like that with dynarmic, 3.6 ms otherwise, and 53 ms in the interpreter.
4. Done: an API as short as that of `AndroidApp`. Methods and fields by their names, objects of the host as arguments and
   results, and code of the host in place of a method. The last one writes to the `ArtMethod` of Android 16. Compiled code of the
   system that has the method inlined goes back to the interpreter.
5. Done: a `Context` and the `Application` of the manifest, by `ActivityThread.handleBindApplication`, which `AppProcess` calls
   in place of the activity manager.
6. Done: the services of the system are proxies for their interfaces in `ServiceManager.sCache`. `DefaultServices` answers what
   the start and the usual methods of a `Context` need, `ArtApp.answer` is for the rest.

64-bit code only. What is missing:

- There are no activities, windows or views on a display.
- The app has one process. A content provider that the manifest puts into another one cannot be used.
- `ArtApp.loadXposedModule` has the APIs of LSPosed (`io.github.libxposed.api` 102) and XposedBridge 90, without the hooks for
  resources and layouts. A module is not reloaded, as its app does not run.
- The dex files cannot be debugged as Java: no breakpoints, steps or local variables of methods for `jdb` or the debugger of an IDE.
  Those of `emulator.attach()` see native code alone. ART has what it takes, which was not tried yet: `libjdwp.so` as an agent,
  with `libopenjdkjvmti.so` and `libdt_socket.so`, all three in the image, would listen on a port of the host. The runtime has to
  be debuggable for that, which has the compiled code of the system go back to the interpreter for a method with a breakpoint. The
  threads of the agent only run while the host calls the guest, so a debugger gets no answer in between.
- A replaced or hooked method of the system is missed where compiled code has it inlined without a trace, which is one that calls
  nothing and cannot fail, such as a getter, and where it has instructions of its own for the method, such as those for
  `String.length`. LSPosed misses these too, a module for it calls `deoptimize` for the caller.
- `/dev/binder` answers nothing but the ping of the service manager. Native code of the system that asks a service ends the
  runtime with an exception that names it. `SystemSensorManager` has its native methods replaced for that reason.
- `disabledCompatChanges` is empty, so an app for an older Android gets the changes for newer ones too. The system has them in
  `/system/etc/compatconfig`.
- The start takes 1.7 s with dynarmic and the `Context` another 0.5 s, most of which dynarmic needs to translate the code. The
  fonts take 0.3 s more when the app uses them for the first time.
- Compiled code of the system finds no method for a frame when ART dumps the threads before it aborts (`Didn't find oat method
  index for virtual method`), which hides the reason for the abort in the log.

## unidbg-ios

### System calls, 64-bit

- The number (`st_ino`) that a file has for the guest, its access time, its change time and a time of birth that the guest
  set last as long as the emulator. The permissions, the owner, the flags and the extended attributes are kept in a file
  next to it on the host. The file itself keeps the permissions of the host, and the guest, which is root, may read and
  write every file whatever they are.
- As on Android `mkdir`, `rename` and `open` with `O_CREAT` make the parents of the path too, and so does `bind` for the
  file of a socket.
- The flags that `chflags` sets are only told by `stat`: a file with `UF_IMMUTABLE` can be written and deleted.
- `kern.version` has the date and the number of xnu of iOS 7.1.2, whatever version the system has.
- `fstat` tells of standard output and standard error as regular files, where a device has a terminal or `/dev/null`, and
  `F_GETPATH` gives `/stdin`, `/stdout` and `/stderr` for the three.
- `mknod` only makes named pipes and fails with `EPERM` for anything else. On the host they are empty files.
- `mmap` does not take an address into account that it is given without `MAP_FIXED`. xnu maps there, or at the next free addresses.
- A symbolic link without a target fails, as Linux as the host does not make one.
- When the guest deletes its working directory, `open(".")` fails, and a file that it makes there makes the directory again.
- `getattrlist` and `setattrlist` fail with `EINVAL` for what is not known: the text encoding, the generation and the time when a
  file came to its directory, so `NSURLAddedToDirectoryDateKey` and `NSURLGenerationIdentifierKey` have no value. No file has an
  access control list, and none can be set.
- The class of data protection of a file is only told: the emulated device is always unlocked, so that every file can be read.
- What is told about a volume, such as how much of it is free, is that of an iPhone 5s and never changes.
- `/var`, `/etc` and `/tmp` are directories, where a device has links to those in `/private`. A file is found under both names,
  but `lstat` tells of no link, `realpath` and `F_GETPATH` keep `/var`, and a list of `/private/var` misses what is in `/var`.
- A signal without a handler does not end or stop the first process, `SIGPIPE` neither: the log warns of it. Only `SIGABRT` ends the
  call.
- A fault goes to the handler of the signal only: `task_set_exception_ports` succeeds without an effect, so a crash reporter
  that waits for Mach exceptions hears of none, and `thread_swap_exception_ports` fails.
- `Process.enumerateThreads` of Frida gives a name and an entry only for the main thread with the bundled libraries: it reads them
  where the pthread library has them since iOS 8. An own pthread library with that layout would change it.
- `dlsym` gives the stub of an export with a resolver, where the dyld of iOS 7 gives what the resolver returns.
- Of the system calls since iOS 8 there are those with a path that is relative to a directory (`openat` to `setattrlistat`),
  `ulock_wait`, `ulock_wake`, `thread_selfusage`, `preadv`, `pwritev`, `getentropy`, `renameatx_np`, `sysctlbyname`,
  `kevent_qos`, `kevent_id` and `persona`. What else a program calls without a function of the library fails with `ENOSYS`, such as
  `clonefileat` and `os_fault_with_payload`, and the log warns of it.
- No program is run by another one: `posix_spawn` and `execve` fail with `EPERM`, or with `ENOSYS` when the process is not in a
  sandbox. Outside of it `fork` and `vfork` make a child.
- A child has ports and services of its own, so no message gets from one process to another, and `notify_post` neither. It also has
  the memory that is mapped with `VM_INHERIT_NONE`. A signal that stops a process does not stop a child. Of the calls about another
  process `kill`, `waitid`, those of groups and sessions, `kevent` and `sysctl` work: `task_name_for_pid`, `getpriority` and
  `setpriority` fail.
- With a firmware each turn of a process compares all memory that is writable, which is the data of all libraries of the system.
- What `setrlimit`, `setpriority` and `setiopolicy_np` set is only told. `aio_read` and the like are done before they return.
- `shm_open` always fails with `EACCES`, and the semaphores of `sem_open` last as long as the emulator.

### Pipes and sockets, 64-bit

- Raw sockets and those for `IPPROTO_ICMP` throw, and so do those for `AF_SYSTEM`, except the one that knows
  `com.apple.netsrc`, by which `getaddrinfo` puts addresses in order.
- `NameService` stands in for `mDNSResponder`, and has Java ask the host for `A`, `AAAA` and `PTR` records. The other types,
  a query for one interface, and browsing for or registering services throw. A record is always valid for 60 seconds, a
  `CNAME` is not told of, and the other threads wait for the host meanwhile. The guest's `/etc/hosts` is only asked, by
  the library, for a name that the host does not have.
- A call that waits goes on when another thread closes its descriptor while a copy that `dup` made is left. A device ends
  the call as without a copy.
- The descriptors of `SCM_RIGHTS` are the only control data. `sendmsg` throws with any for UDP, and `recvmsg` never gives
  what an option asks for, such as `SO_TIMESTAMP` or `IP_RECVDSTADDR`.
- A socket that is sent over itself, or two that are sent over each other, stay open when the guest closes them. The kernel
  looks for those.
- `MSG_OOB` throws for TCP, as Java does not tell urgent data from the rest. So do the flags of `send` and `recv` that are
  not known. For an option that is not `getsockopt` fails with `ENOPROTOOPT`, and `setsockopt` succeeds, where a device fails:
  the log warns of both.
- When the other side has ended a TCP connection and then resets it, only the next write tells: a poll and a kqueue still
  report the end alone, as on Android.
- `EVFILT_READ` gives the size of the next datagram for a UDP socket, where a device gives that of all, and 1 for a TCP
  socket that listens, however many connections wait.

### Loading, 64-bit

- The initializers of a program get its path as the only argument. What `callEntry` is given comes too late for them.
- A library with a strong symbol that no other library has is loaded, where a device does not load it. Its initializers do
  not run then, which the log warns of, unless `forceCallInit` is true. Those of one with chained fixups run in any case.
- `libsystem_additions` (`src/main/native/ios/libsystem`) has most of what the headers of the SDK declare in `libSystem` since
  iOS 8. A function that is missing is 0, so a call of it jumps there:
  - Those that need a server or a kernel object of their own: `xpc_session_*`, `xpc_listener_*` and `xpc_peer_requirement_*`,
    `os_workgroup_*`, `mach_eventlink_*`, vouchers, corpses and snapshots of a volume.
  - `DNSServiceAttribute*`, the `vis.h` functions that take a size (`strnvis`, `strsnvis`), those of `mach-o/arch.h`,
    `mach-o/swap.h` and `mach-o/utils.h` for a slice, `backtrace_from_fp`, `backtrace_async` and `backtrace_image_offsets`,
    `pthread_stack_frame_decode_np`, and the exact predicates of `simd` (`simd_orient`, `simd_incircle`, `simd_insphere`).
  - `aio_readv`, and those of iOS 26 and 27: `dup3`, `pipe2`, `fdclosedir`, `scandirat`, `getumask`.
  - Of ASL what works on an object of `asl_new` or `asl_open` alike, such as `asl_release` and `asl_append`: in iOS 7.1 a client
    does not tell what it is.
  - Of `libobjc` `objc_enumerateClasses` and `objc_copyImageHeaders`, and of CoreFoundation
    `CFStringCreateStringWithValidatedFormat` and `CFBundleCopyLocalizedStringForLocalizations`.
- `libsqlite3` has neither the encryption of Apple nor its functions with a block, and a database that is opened with
  `SQLITE_OPEN_FILEPROTECTION_...` gets no other class than any file.
- `libicucore` is ICU 51 and misses 290 functions of its headers.

### Swift

`src/main/native/ios/swift/README.md` tells where each library is from. `exports.py` next to it lists what one of them misses of
the SDK. A symbol that is missing is 0, so its use jumps there or reads from it.

- What newer systems added to the overlays is there for `Foundation`, `Dispatch`, `os`, `Darwin`, `ModelIO` and `QuartzCore`, as
  far as it is used most. The other ones are as of Swift 5.2: `CloudKit`, `Accelerate`, `AVFoundation`, `CoreLocation`,
  `HomeKit`, `Photos` and `XPC` miss most, and `Network` nearly all of the API of iOS 26. `UniformTypeIdentifiers` is that of
  iOS 15 and misses `NSItemProvider` and the types since iOS 18, such as `UTType.tarArchive`. `simd` has no math of vectors in
  Swift (`simd.sin`).
- Of Foundation these are missing: the formats of `Duration`, `Calendar.RecurrenceRule`, `Predicate` and `Expression`,
  `LocalizedStringResource`, `URL.FormatStyle` and `URL.Template`, `ProgressManager`, `Morphology`, the typed notifications and
  the attributed strings of iOS 26.
- `libswiftFoundation` behaves as that of iOS 15: `JSONEncoder` sorts keys as `NSJSONSerialization` does, where iOS 17 goes by
  their bytes.
- `Date.FormatStyle`, the formats of numbers and lists and the like need 25 functions that ICU 51 does not have (`unumf_*`,
  `ulistfmt_*`, `ureldatefmt_*`, `ufieldpositer_*`), and the grammar of a text a class that Foundation does not have,
  `NSMorphology`. ICU 51 also knows less of locales: "en" is the parent of "en-AU", not "en-GB".
- `Accelerate` misses 358 functions of vDSP, vForce and vImage, `Network` 152 of `nw_*`, and `CoreGraphics` 40 for paths and
  contexts, as the stand-ins do not have them. `Security` misses those that only the TLS of `Network` takes: `sec_protocol_*`,
  `sec_identity_*`, `sec_trust_*` and `sec_certificate_*`.
- `WebKit` needs the `ProxyConfiguration` of `Network`.
- Without a library here: `CarPlay`, `CoreMIDI`, `CryptoTokenKit`, `ExtensionFoundation`, `HealthKit`, `IdentityLookup`,
  `MLCompute`, `NearbyInteraction`, `OSLog`, `PassKit`, `PencilKit`, `QuickLook`, `ShazamKit`, `SoundAnalysis`, `Spatial`,
  `Speech` and `VideoToolbox`.
- `CryptoKit` has the public interface only: what Apple keeps for its own frameworks is missing. A key of its `SecureEnclave`
  is an ordinary one, and neither its access control nor the `LAContext` counts.
- The signposts of an `OSSignposter`, and those of C, are enabled but shown nowhere. What is private in a message of the log is
  shown, as with a debugger, also with `mask.hash`.

### Libdispatch and system services

- Nothing limits how many threads run the blocks of the global queues at a time: the kernel has a limit.
- `dispatch_sync` never waits for what is on the main queue before it, whose blocks nobody runs while the harness waits for a
  function. A workload loop is a serial queue.
- `EVFILT_VNODE` only tells of what the guest does to a file, not of what the host does. For messages, of UDP or `AF_UNIX`,
  the low water mark of `NOTE_LOWAT` is ignored. A kqueue never tells of the end of the standard input, and a poll always
  tells that there is some.
- For the libraries of iOS 7.1 launchd knows the services `notifyd`, `configd`, `securityd` and the system log only, and of the log
  nothing but the messages in `mach_msg_trap`. `NSFileCoordinator` does nothing, by a default in `.GlobalPreferences.plist`, as there is no
  `filecoordinationd`.
- `thread_get_state` has the general registers only, a thread that suspends itself goes on, and there is no `task_suspend`.
  What `host_statistics` tells of the memory of the system, and `task_info` of faults, messages and system calls, are the
  numbers that a device had once.
- What libdispatch has since iOS 8 is made with the functions of iOS 7.1: the assertions about the current queue do not check
  anything, a class of the quality of service changes nothing, a queue that should be inactive at first is active at once,
  and a workloop is a serial queue. A source of the type `DISPATCH_SOURCE_TYPE_DATA_REPLACE` ends the program.

### CFNetwork and Security

`CFNetwork`, `Security` and `SystemConfiguration` are those of iOS 7.1.2. What they ask the system for is played in Java
(`configd`, `notifyd`, `securityd`, the routes), as far as a program needed it:

- What newer systems added to `Security` is in `libsecurity_additions` (`src/main/native/ios/foundation`). The TLS below is
  that of iOS 7.1.2 with the suites that have AES-GCM: up to TLS 1.2, without session tickets and a stapled answer of OCSP,
  for which there are functions that change nothing. A client that falls back to TLS 1.0 does not tell so
  (`TLS_FALLBACK_SCSV`), and knows neither X25519 nor signatures of RSA-PSS and of ECDSA with SHA-384. A server has neither
  ECDHE nor a way to ask for another handshake.
  With datagrams of 64 bytes, the least that `SSLSetMaxDatagramRecordSize` takes, it fails with -1, as on macOS.
- Safari has no passwords to share with an app, and nobody is there to agree to keep one (`SecAddSharedWebCredential`).
- The policies that a certificate is checked with are those of iOS 7.1.2. Newer systems refuse a server whose name is only the
  common name of its certificate, a wildcard for a part of a name, a certificate that does not say that it is for a server,
  and one that is valid for a long time.
- A key of the Secure Enclave is an ordinary one, whose number the keychain file has. The keychain throws for
  `kSecMatchHostOrSubdomainOfHost`, and tells of the access control of an item only when it was added with one.
- An `NSURLSession` has HTTP/1.1 and TLS up to 1.2.
- The trust of a certificate tells nothing about extended validation and asks for no revocation. A chain without its
  intermediates fails, which a device may complete with those that it has seen before. A certificate that Java does not read
  throws, for example one without a subject whose alternative names are not critical.
- The keychain throws for an identity, that is a certificate with its private key, and for `kSecUseItemList`. Items with
  `kSecAttrSynchronizable` stay on the device.
- The services `com.apple.networkd` and `com.apple.SystemConfiguration.SCNetworkReachability` are not there. The frameworks go
  on without them, but `CFNetwork` prints lines to the standard error output for each connection.
- `notifyd` throws for a registration that wants a signal or writes to a file descriptor, and knows only of what the process
  itself posts.
- `SCNetworkReachability` and the dynamic store follow `getNetworkInterfaces`, but the WiFi network of
  `CNCopyCurrentNetworkInfo` and that of `Network` are always the same.
- `close` closes a descriptor that has a guard, where the kernel ends the program. The system call `disconnectx` is missing,
  and `connectx` throws for more than one address.

### Other stand-in frameworks

The rest of the frameworks are stand-ins as well, most of them empty, so that a program that links them loads. A missing
class is nil, and so is all that it is asked for. Those that give wrong answers, the ones most worth doing again first:

- What newer systems added to Foundation is in `libfoundation_additions` and `libcorefoundation_additions`
  (`src/main/native/ios/foundation`), as far as it is used most:
  - These classes are missing, and so are the methods that need them: `NSURLSessionWebSocketTask`, `NSURLSessionStreamTask`,
    `NSPresentationIntent` and the options for Markdown, those for the grammar of a text (`NSMorphology`, `NSInflectionRule`,
    `NSTermOfAddress`), `NSLocalizedNumberFormatRule`, `NSKeyValueSharedObservers` and `NSFileProviderService`. Such a class
    is nil, and so is all that it is asked for.
  - These methods are missing, a call of which raises an exception with their name: what newer systems added to
    `NSFileVersion`, `NSXPCConnection` and its listener, the methods of `NSLinguisticTagger` with a unit, those that remove
    cookies and responses since a date, the cookies of an application group (`sharedCookieStorageForGroupContainerIdentifier:`),
    `-[NSPredicate allowEvaluationWithValidator:]`, the `delegate` of a task, and uploads that go on where they ended.
  - The quality of service of an operation or of a queue changes nothing, nor does the formatting context of a date or number
    formatter. `allowsFractionalUnits` of `NSDateComponentsFormatter` has no effect on a device either.
  - The formatters know what ICU 51 and a table here have of a language. Units of `NSMeasurementFormatter` have names in English
    and Chinese, and the symbol otherwise. Short relative times are there for the same two, the long texts otherwise. Intervals
    and lists have the wording of 2013 in some languages: a comma before "e" in Italian, " - " for some intervals. There is no
    "this hour", and `en_GB`, `en_AU` and `en_CA` use the names of units of `en_US`.
  - `NSPersonNameComponentsFormatter` takes a name apart by rules, a device with the help of a dictionary: a name of four words or
    a surname with "van" may come out in another way.
  - A number that a unit is converted to has 15 digits when it is written, on a device 17.
  - The errors of iOS 27 for a file also have its `NSURL`, and there are small differences in what a cookie, a lock, a thread and
    `NSURLComponents` say as their `description`.
  - The frameworks have their texts in English and Chinese only.
  - An app without the language of the user has a `currentLocale` in the language of its own localization on newer systems ("en_TW" for
    "zh-Hant-TW"), here it is "zh_TW" as on iOS 7.1. Since which version is not known.
  - The localization for "zh-Hant-HK", "es-MX", "en-AU", "pt-AO" and the like is that of the language, not the nearest one of a bundle
    ("zh-HK", "es-419", "en-GB", "pt-PT").
  - `NSURLSessionTaskMetrics` has no dates of the lookup of the name, the connection and the sending of a request, no size of its
    header, no local address and nothing about TLS, as iOS 7.1 does not tell them. A response from the cache is not told apart.
  - `NSCalendar` does not fill in `dayOfYear` of components and does not go by it.
  - `NSURL` differs from that of iOS 27 for texts with a scheme that is none (`1a:b`, a path there), with a user that has a colon
    and with a `#` behind a scheme without a slash (`about:blank#a` has `%23` here, as up to iOS 26). There is no URL
    for a text with half of a surrogate pair, and `NSURLComponents` has a `string` for a host that cannot be one (`a b`).
  - `NSData` knows no Brotli.
  - An `NSNumber` is as in iOS 7.1. In iOS 26 `decimalValue` of a `double` has the digits of `-[NSDecimalNumber initWithDouble:]`
    (`0.3000000000000000512` for `0.1 + 0.2`, here `0.3`), and `descriptionWithLocale:` with a locale has 16 digits instead of 15.
    Since when is not known. The product of an integer and the `multiplier` of a formatter ends at `ULLONG_MAX`, on a Mac it
    does not, and numbers from 2^53 on are spelled out with the digits of a `double`, as on a Mac.
- `Network` tells of a WiFi network that never changes, and a harness cannot choose another one. There is only the path
  monitor: no `nw_connection`, `nw_endpoint` or `nw_parameters`.
- `UIKit` and `CoreGraphics` read and draw images, but no paths, gradients or text, and there is no `UIFont` and no
  `UIGraphicsImageRenderer`:
  - Only PNG files are read and written: no JPEG, and an asset catalog gives no image.
  - Every image and bitmap has 8 bits for a component, in gray or RGB. The colors of one color space are not converted to
    those of another, Display P3 for example.
  - An image that is scaled gets colors that are only close to those of a device, which has other filters.
  - An image with an orientation other than up is drawn as it is stored, and a rectangle to clip to that is turned gives
    the one around it.
- `IOKit` has the registry of an iPhone 5s, but no drivers behind it:
  - `IOServiceOpen` fails for every service, and nothing is ever added to the registry or taken out of it.
  - The functions for events (`IOHIDEventSystemClient...`) give nothing.
- `MGCopyAnswer` answers all of its questions, those for protected keys as the entitlements of the process allow. What is not
  known of the phone gives no answer, though a device has one: `MobileEquipmentIdentifier`, what the baseband was signed
  with, the bundle of the carrier. The IMEI and the ICCID are made up. `touch-id` is false, but true on the device that the
  registry is from. `MGSetAnswer` cannot change the name of the device.
- Of the entitlements only what MobileGestalt and `csops` or `xpc_copy_entitlement_for_self` tell of them has an effect. The
  sandbox is all or nothing: `sandbox_check` denies every operation or, outside of one, none.
- `CoreMedia` has `CMTime` and `CMTimeRange` only: clocks, timebases, sample buffers, block buffers, format descriptions
  and `CMTimeMapping` are missing. The functions answer as those of macOS 26. The last digits may differ when a value does
  not fit into 64 bits at the timescale that the result should have.
- `CoreTelephony` has `CTCarrier` and `CTTelephonyNetworkInfo`, for one SIM, but none of its other classes, such as
  `CTCellularData`, `CTCallCenter` and `CTSubscriberInfo`.
- `JavaScriptCore` has no `JSContext`: a script gives nil.

Not worth it as long as nothing asks for them: `AppKit`, `AVFoundation`, `CoreData` and `CoreText`, which hold a few
classes or names each, and the private frameworks. But for `CoreServicesInternal`, which is that of iOS 7.1, these are
empty or have what `libMobileGestalt` uses. Of the libraries here only `liblockdown` uses more: two functions of
`MobileKeyBag`.

### The frameworks of iOS 7.1.2 in place of the stand-ins

The shared cache of an iPhone 5s with iOS 7.1.2 (one file of 373 MB, 702 images) has the real frameworks, of the same versions
as the libraries here: Foundation 1047.25, libobjc 228, libpthread 57.10.3. The disk of the device has none of them as files.
`src/main/native/ios/shared_cache/convert.py` makes a library of its own out of an image of the cache, which `MachOLoader`
loads as it is, so far of `CFNetwork`, `Security` and `SystemConfiguration`.

- A cache that is read on the device itself has been slid by the kernel in the pages that were in use, by an amount that
  changes with every start. Each page has to be looked at, and the pointers of 5848 of the 9079 be moved back. The script does
  not do that: the cache of a firmware has no such pages.
- Converting `CoreTelephony` failed at a pointer that is not understood yet. `UIKit` and `CoreGraphics` were not tried.

### The libraries of a firmware

`setFirmware` of `DarwinApp.Builder` and `DarwinEmulatorBuilder` runs a target on the dyld shared cache of iOS 7.1.2, 8.4.1,
9.3.5, 10.3.3, 11.4.1 or 12.5.8 for the iPhone 5s, of 13.7, 14.8 or 15.8.8 for the iPhone SE, of 16.7.16 for the iPhone 8, of
18.7.13 for the iPhone XR, or of 17.7, 26.6.2 or 27.3.1 for the iPhone SE of the 2nd generation, in place of the libraries of
iOS 7.1 and the stand-ins.
`SharedCacheLoader` maps the cache at its own address and initializes the images that the target needs, and the daemons that its
libraries ask are played in Java. Of the tests for the libraries of iOS 7.1 two thirds pass with it. The others are built for a
newer system, or expect what iOS 7.1 has.

- No other version was tried, neither another one of these systems. One that works goes into the enum `Firmware`, which lets
  no other be set.
- The image in an IPSW up to iOS 9 is encrypted, and has HFS+ in place of APFS, so only the packages of updates can be read.
- `UIApplicationMain` launches an app and has its scene active, but nothing is drawn on the screen: the render server takes what
  it gets and drops it. A view draws into a context of its own all right. There are no touches, no rotation, and the app never
  leaves the foreground.
- These daemons are asked and not there: `logd`, `cfprefsd` (CoreFoundation reads and writes the files itself then), `pasted` for
  the pasteboard, `containermanagerd`, `profiled`, `mediaserverd`, `aggregated`, and of SpringBoard and `backboardd` the status
  bar, the keyboard of another process and the events of the hardware. The interfaces of those that are there throw or fail
  with a WARN for what no library has asked so far.
- A program made with the SDK of iOS 27 can have a library that is loaded when it uses it first (`LC_LAZY_LOAD_DYLIB_INFO`). This
  works for the libraries of the cache, which are bound already. In a program of its own `_dyld_lazy_load` throws.
- `LC_FUNCTION_VARIANTS` lets a library have a function in several versions, for the processor or the kind of process, since
  iOS 26. Always the default one is taken.
- What the unpacked directory has besides the cache is chosen by what UIKit has asked for: `LinguisticData` has English and
  Chinese only, as all languages take 0.6 GB, and most private frameworks lack their resources.
- The WiFi network, the right to use the location, which nobody was asked for yet, and the finger that is always the right one are
  fixed. The carrier, its SIM and the identifiers of `UIDevice` and `ASIdentifierManager` can be set.
- `os_log` only writes to the standard error with `OS_ACTIVITY_DT_MODE` in the environment, and `NSLog` always.
- The volumes are still those of iOS 7.1.2, HFS with its name.
- `TCP_INFO` tells of no round trip times and counts a packet for each call.
- Inside of the cache the images are bound to each other already, so a `HookListener` sees only the symbols of the target. An
  inline hook reaches the others.

### Programs of macOS

`DarwinApp` runs them with the libraries of the Mac that it runs on, from its dyld shared cache, and apps elsewhere with those of iOS.

- With the libraries of iOS AppKit is a stub.
- A disk image that is encrypted, has a volume with files that HFS+ compressed or that have more than 8 extents, or has not
  exactly one app at its top is refused with an exception, as there was no such one to try.
- There is no window server, and none of the services that AppKit asks to launch an app, so `NSApplicationMain` does not get to
  the delegate.
- The keychain of files, which is the default of macOS, needs `securityd` (`com.apple.SecurityServer`), and that asks
  `com.apple.system.opendirectoryd.libinfo` for the user. Without it `SecKeyCreateRandomKey` fails with -50 unless
  `kSecUseDataProtectionKeychain` is given.
- The guest is root with the home directory `/var/mobile`, and `getpwuid` tells of `mobile`. The volumes and the network
  interfaces are those of an iPhone.
- A platform binary, one of those that come with macOS, wants 24 GB of addresses for malloc at 0x7180000000, which are above
  those that the hypervisor backend has.
- macOS 11 to 15 are refused, as their version numbers are not those of the iOS that has the same dyld.
- The files are copied when the guest opens them, which takes long for large ones, and links are followed.

## Backends

### dynarmic

- For arithmetic with half precision the bits FZ16 and AHP of FPCR have no effect on a host without these instructions, such
  as an Intel one or a Cortex-A72.
- On Intel hosts FPSR has the exceptions of the host: the flags for denormals are missing, for example.
- What Apple's libraries only use when the CPU says that it has it is missing: `FMLAL` and `FMLSL` of half precision, `BFCVT`
  and the like, `USDOT`, memory tags, `UMIN` and `UMAX` of general registers, SVE and SME. A conversion of a fixed-point number
  of 64 bits to half precision is missing too.
- An exclusive load or store that is not aligned raises no fault.
- A `DC ZVA` with an address in the middle of a block that is not mapped faults at the start of the block, on unicorn2
  at the address given.

### kvm

- See [backend/kvm/TODO.md](backend/kvm/TODO.md).

### hypervisor

- The store-exclusive limit that `backend/kvm/TODO.md` describes for 64-bit code.
