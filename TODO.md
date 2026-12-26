# TODO

What is known to be missing, or to differ from a real device, by module. Checked in the code when it was written down:
take out what gets done, and add what a change leaves open.

## unidbg-api

- Without the thread dispatcher a thread of the guest never runs, so a call that waits for one waits for good. This
  includes `pthread_join`. On Android the log warns of it.
- The handler of a signal runs on a stack of its own, neither on that of the thread nor on the one that `sigaltstack` sets.

## unidbg-android

### System calls

- Timers throw with `CLOCK_TAI`, `clock_gettime` with the clock of a file, and `clock_nanosleep` with one that counts the
  time the guest runs.
- Without the thread dispatcher the signal mask of `ppoll`, `pselect6` and `epoll_pwait` has no effect.
- `epoll_ctl` throws with events like `EPOLLEXCLUSIVE`, and with `EPOLLET` for a file that is not a pipe, a socket or one
  of `eventfd`, `timerfd` and `signalfd`. `EPOLLPRI` is accepted and never reported.
- `select` and `pselect6` report nothing for `exceptfds`: there is no out-of-band data.
- `chdir`, `symlinkat` and `linkat` are not implemented, and `getcwd` gives `.` instead of a path.
- The permissions, the owner and the number (`st_ino`) that a file has for the guest last as long as the emulator. The file
  on the host keeps its own permissions, and the guest, which is root, may read and write every file whatever they are.
- `mkdir`, `rename` and `open` with `O_CREAT` make the parents of the path too, where a device fails with `ENOENT`: the
  root directory does not have all the directories that a device has.
- `fallocate` only makes a file longer. The other modes, such as `FALLOC_FL_PUNCH_HOLE`, fail with `EOPNOTSUPP`.
- `/proc/self/maps` has segments of a library that start where their content does, not at the page, all with the offset 0
  and the inode 0.
- The link in `/proc/self/fd` leads to the name a file had when it was opened, also after it was renamed or deleted.
- On Windows a directory cannot be renamed while the guest has a file in it open, `rename` throws then.
- Two mappings of one file with `MAP_SHARED` see what is stored to the other only after a call that reads, writes or maps
  the file, or `msync`.
- Descriptors that `dup` made share `FD_CLOEXEC`, where each has its own.
- Without the thread dispatcher `poll` and `ppoll` report every file as ready and `select` ignores its timeout, unless a
  TCP or UDP socket, a `timerfd` or a `signalfd` is among the files.
- Without the thread dispatcher a signal that `tgkill` sends, which is what `raise` does, is lost.
- `fork` fails with `ENOSYS`, or with a `ProgramRunner` works like `vfork`: the child runs on the memory of its parent, which
  goes on when the child calls `execve` or `_exit`. `getpid` gives the child the pid of its parent.
- A program that a `ProgramRunner` runs has ended before the parent goes on, so it gets no input that the parent writes
  later, as with `popen` for writing.
- `waitid` throws for a process group.

### Pipes and sockets

- A connected UDP socket throws when it sends to another address than that of its peer, and one that joins a multicast
  group is told that it did, but gets nothing from it.
- `sendmsg` throws with control data, such as the descriptors of `SCM_RIGHTS`, and `recvmsg` never gives any.
- Raw sockets, those for `IPPROTO_ICMP` and `shutdown` of a UDP socket throw.
- `SIOCGIFNETMASK`, `SIOCGIFMTU` and the requests about wireless networks, such as `SIOCGIWAP`, are not implemented.
- The flags of `send` and `recv` that throw are among others `MSG_WAITALL` and `MSG_MORE`, and `getsockopt` throws for all
  but `SO_ERROR` and `TCP_NODELAY`.
- When the other side has ended a TCP connection and then resets it, only the next write tells: `poll` and `epoll_wait`
  do not report `EPOLLERR` and `EPOLLHUP` before.
- A TCP socket that listens loses its port with `shutdown`, so another `listen` takes a free one.
- A write to a socket pair that is full fails with `EPIPE` and a `SIGPIPE` when the other end is closed meanwhile, where
  Linux gives `ECONNRESET`, or `EPIPE` without the signal.
- The threads of an app have `SIGPIPE` blocked, as well as `SIGQUIT` and `SIGUSR1`: here a thread starts with an empty mask.

### JNI

- `DestroyJavaVM` is not implemented.
- With `ProxyClassFactory` native code gets another object each time for the same object of the host, so `IsSameObject`
  tells them apart.
- The memory of `ByteBuffer.allocateDirect` stays allocated until the emulator is closed, also when no reference to the
  buffer is left.
- With `ProxyClassFactory`, `ByteBuffer.allocateDirect` gives a buffer of the host, whose memory native code cannot reach:
  `GetDirectBufferAddress` logs a warning and returns `NULL`.

### Loading

- `dlvsym` does not look at the version it is given: it finds what `dlsym` finds.
- An `InitFunctionListener` is not told about the init functions that run because native code calls `dlopen`.
- `dlclose` neither calls the destructors of a library nor lets go of the libraries that it needed.
- `dl_iterate_phdr` does not tell where the thread local variables of a library are (`dlpi_tls_modid`, `dlpi_tls_data`).
- When native code calls `dlopen` for a library with functions that a resolver picks (`STT_GNU_IFUNC`) the KVM backend
  throws: it does not run a call inside a call.
- The auxiliary vector has `AT_HWCAP`, `AT_HWCAP2`, `AT_PAGESZ` and `AT_RANDOM` only.
- A program that is linked statically does not load, as it has no dynamic section.
- With the libraries of Android 16 (`AndroidResolver(36)`), which are for 64-bit code only: their properties are those of
  the emulator of the Android SDK, and there are no system libraries of the versions between 6.0 and 16.
- `android_dlopen_ext` is not implemented: with the libraries of Android 6.0 it returns `NULL`, with those of Android 16
  it fails with its name.

## unidbg-ios

### System calls, 64-bit

- The number (`st_ino`) that a file has for the guest, its access time, its change time and a time of birth that the guest
  set last as long as the emulator. The permissions, the owner, the flags and the extended attributes are kept in a file
  next to it on the host. The file itself keeps the permissions of the host, and the guest, which is root, may read and
  write every file whatever they are.
- As on Android `mkdir`, `rename` and `open` with `O_CREAT` make the parents of the path too, and so does `bind` for the
  file of a socket.
- The flags that `chflags` sets are only told by `stat`: a file with `UF_IMMUTABLE` can be written and deleted.
- `fstat` tells of standard output and standard error as regular files, where a device has a terminal or `/dev/null`.
- `symlink`, `link` and `lchown` are not implemented. Links that the host made are followed, and `lstat`, `readlink` and
  `getdirentries64` tell of them.
- `setattrlist` sets the times of a file. The Finder info that it is given is ignored.
- A signal without a handler does not end or stop the process, `SIGPIPE` neither: the log warns of it.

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
  not known, and `getsockopt` for an option that is not. `setsockopt` logs that and succeeds, where a device fails with
  `ENOPROTOOPT`.
- When the other side has ended a TCP connection and then resets it, only the next write tells: a poll and a kqueue still
  report the end alone, as on Android.
- `EVFILT_READ` gives the size of the next datagram for a UDP socket, where a device gives that of all, and 1 for a TCP
  socket that listens, however many connections wait.

### Loading, 64-bit

- The initializers of a library get neither the arguments nor the environment of the process: `argc` is 0, and `argv`,
  `envp` and `apple` are `NULL`.
- `+[NSBundle bundleForClass:]` gives nil for a class of a library that is no framework, where a device gives a bundle for
  the folder of the library.
- The initializers of a library with a symbol that is not bound do not run, and nothing tells of it, be it loaded with
  `Memory.load`, `Memory.dlopen` or the guest's `dlopen`. A weak symbol that is missing counts too, though it is meant to
  be `NULL` then. The current Xcode gives a Swift library that imports Foundation such a symbol,
  `__swift_FORCE_LOAD_$_swiftXPC`, as there is no `libswiftXPC` here, and an initializer if it is for a system as old as
  iOS 12. `forceCallInit` runs them, and an IPA is not affected.
- When it is a dependency that has such a symbol its constructors run, but its `+load` comes after the constructors of the
  library that needs it. In an IPA the `+load` methods of the program and its libraries all run before the first of their
  constructors. A device calls the `+load` and the constructors of one library after the other, a dependency first.
- An `@rpath` of `@loader_path` alone is taken for the name of a folder, and one that starts with `@loader_path/` is
  ignored: a library is then only looked for in the folder of the one that needs it.
- When a library that is linked upward needs another one upward itself, that one is not loaded. `Memory.dlopen` logs
  `resolve needed library failed` then, `Memory.load` nothing.

### Swift

- `async` and `await` end in a call of the address 0: `libswift_Concurrency` calls `voucher_adopt`, which iOS 7.1 does not
  have and `SymbolResolver` does not add. With a function that does nothing in its place a task group runs.
- The libraries for the frameworks lack what the stand-ins for these lack: `libswiftFoundation` 79 symbols, `libswiftNetwork`
  80, `libswiftUniformTypeIdentifiers` 167, `libswiftCoreGraphics` 17, `libswiftAVFoundation` 13, `libswiftUIKit` 5. The use
  of one jumps to the address 0 or reads there.
- No test runs Swift code: `SwiftTest` is a program to start by hand.

### Libdispatch and system services

- Without the thread dispatcher no thread runs the blocks of a global queue. With it nothing limits how many threads there
  are at a time: the kernel has a limit.
- `dispatch_sync` does not wait for the blocks that are on the queue before it: `LibDispatchPatcher` makes every queue
  look empty to it.
- `EVFILT_VNODE` only tells of what the guest does to a file, not of what the host does. For messages, of UDP or `AF_UNIX`,
  the low water mark of `NOTE_LOWAT` is ignored. A kqueue never tells of the end of the standard input, and a poll always
  tells that there is some.
- Launchd knows the notification center and the system log only, and of these nothing but the messages in
  `mach_msg_trap`. `NSFileCoordinator` does nothing, by a default in `.GlobalPreferences.plist`, as there is no
  `filecoordinationd`.
- `thread_get_state`, `thread_info` and the other requests about a thread tell of the one that runs, whatever port they
  are sent to, and `task_threads` gives no threads.

### CFNetwork and Security

Both frameworks are stand-ins with a few functions (`src/main/native/ios/Frameworks`), not those of iOS 7.1. A function that
they lack is not bound: a call of it jumps to the address 0, and nothing tells its name.

- Foundation uses 283 symbols of `CFNetwork`, of which 269 are missing. Among them are `CFURLRequestCreate`, so that
  `[NSURLRequest requestWithURL:]` fails, and all of the connections, the cookies, the cache and `CFHTTPMessage`:
  `NSURLConnection` makes no request.
- The tasks of an `NSURLSession` are `nil`, so no completion handler is called.
- `CFURLRequestSetTimeoutInterval` does nothing, and `CFNetworkCopySystemProxySettings` always tells of a device without a
  proxy.
- The keychain knows an item by `kSecClass` and `kSecAttrAccount` alone: `kSecAttrService` and the access groups are
  ignored, and a query without an account finds nothing. It gives the data only, and that only for `kSecMatchLimitOne`.
  `SecItemAdd` replaces an item where a device fails with `errSecDuplicateItem`, and `SecItemUpdate` is missing.
- `SecKeyRawVerify` succeeds with any signature, and a `SecKey` does not keep what it was made from.
- `SecRandomCopyBytes` always gives the bytes 0, 1, 2 and so on.
- `SecTrust`, `SecPolicy`, `SSLContext`, and all of `SecCertificate` but `SecCertificateCreateWithData` are missing.

### Other stand-in frameworks

The rest of the frameworks are stand-ins as well, most of them empty, so that a program that links them loads. A missing
class is nil, and so is all that it is asked for. Those that give wrong answers, the ones most worth doing again first:

- What newer systems added to Foundation is in the stand-in for `UIKit` (`new_foundation.m`), as far as it is used most:
  - 279 of the methods that iOS 8 and later added to the classes of iOS 7.1 are missing, a call of which raises an exception
    with their name. So are 67 classes, such as `NSISO8601DateFormatter`, `NSDateInterval`, `NSMeasurement` and
    `NSItemProvider`: they are nil, and so is all that they are asked for.
  - An unarchiver of `initForReadingFromData:error:` raises an exception for wrong data, where a device sets its `error`.
  - The quality of service and the underlying queue of an `NSOperationQueue` are ignored.
- `SystemConfiguration` and `Network` tell of a WiFi network that never changes, and a harness cannot choose another one. A
  name counts as reachable without a look whether there is such a host. Of `Network` there is only the path monitor: no
  `nw_connection`, `nw_endpoint` or `nw_parameters`.
- The interfaces that `getifaddrs` gives are those of the host with their names, so there is an `en0` only on a Mac: a
  target that looks there for the address of the WiFi network finds none on Linux and Windows. A harness cannot give others,
  as it can on Android with `AndroidSyscallHandler.getNetworkIFs`. The IPv6 addresses and the loopback interface are left
  out.
- `UIKit` and `CoreGraphics` read and draw images, but no paths, gradients or text, and there is no `UIFont` and no
  `UIGraphicsImageRenderer`:
  - Only PNG files are read and written: no JPEG, and an asset catalog gives no image.
  - Every image and bitmap has 8 bits for a component, in gray or RGB. The colors of one color space are not converted to
    those of another, Display P3 for example.
  - An image that is scaled gets colors that are only close to those of a device, which has other filters.
  - An image with an orientation other than up is drawn as it is stored, and a rectangle to clip to that is turned gives
    the one around it.
- `IOKit` has the registry of an iPhone 5s, with made-up numbers for what identifies a device, but no drivers behind it:
  - `IOServiceOpen` fails for every service, and nothing is ever added to the registry or taken out of it.
  - The functions for events (`IOHIDEventSystemClient...`) give nothing.
- `MGCopyAnswer` answers all of its questions, those for protected keys as the entitlements of the process allow. What is not
  known of the phone gives no answer, though a device has one: `MobileEquipmentIdentifier`, what the baseband was signed
  with, the bundle of the carrier. `MGSetAnswer` cannot change the name of the device.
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

### The dyld shared cache of a device

Loading the cache of a real system in place of the libraries of iOS 7.1 and of the stand-ins is feasible for iOS 12. It was
tried in December 2026 with that of iOS 12.5.8 for the iPhone 5s (one file of 1.2 GB, arm64, 1433 images) and a probe of 200
lines, on unicorn2 and in part on dynarmic. It would replace most of the two sections above with the code of Apple.

What the probe has shown:

- The cache maps at its own address, `0x180000000`, which is free. The 12.4 million pointers of its data (slide info version
  2) take 0.2 seconds to decode and all of it 0.5 seconds to copy, once per emulator. Its images are bound to each other
  already, so there is nothing to look up, and only those that the target needs have to be initialized: 58 for Foundation, 235
  for UIKit.
- Functions that need no initialization run at once (`strlen`, `crc32`, `CC_SHA256`). With what follows made up by the probe,
  so do `libSystem` for the most part, `libobjc`, which takes the classes of the 58 images, and Foundation: strings, `NSUUID`
  and `NSProcessInfo` answer rightly.

What it takes:

- A commpage at `0xfffffc000`, the system calls `sysctlbyname` (274) with `kern.osvariant_status` and `getentropy` (500), and
  the mach traps `thread_get_special_reply_port` (50) and `host_create_mach_voucher` (70). `bsdthread_register` has to tell
  of the features of the work queues, without which libdispatch stops (seen with `NSISO8601DateFormatter`).
- Of what `libdyld` asks for with `_dyld_func_lookup`: `__dyld_objc_notify_register`, `__dyld_get_shared_cache_range`,
  `__dyld_get_image_header_containing_address`, `__dyld_process_is_restricted`, `__dyld_register_for_image_loads` and
  `__dyld_is_memory_immutable`.
- `MachOLoader` has to take an image that is mapped and bound already, with its symbols in the common `__LINKEDIT`, and to
  leave out the patches for the libraries of iOS 7.1 and the `override` ones.
- XPC is where the probe ends: `NSLocale` asks `launchd` for `notifyd`, and `NSUserDefaults` waits for good, which was not
  followed further. The daemons have to be played, as `mDNSResponder` is, each with a protocol of its own to sample. This is
  likely most of the work, and what UIKit, the keychain and CFNetwork need of it is not known yet.

What speaks against more than that:

- The cache belongs to Apple and is too large to ship. A harness has to name the file, taken from the IPSW of the user, so
  the libraries of iOS 7.1 have to stay for all the others.
- Every emulator has a copy of 1 GB, as a `Backend` cannot map the memory of a file. `uc_mem_map_ptr` of unicorn2, KVM and the
  hypervisor could, and then share what is not written.
- iOS 16 (seen in 16.7.11 for the iPhone X, still arm64) has no `_dyld_func_lookup` any more: `libdyld` calls a C++ object of
  dyld 4 through its table of methods, and iOS 18 another one again. Its cache is split into many files.
- From the A12 on the cache is arm64e, with slide info version 5 for new systems (seen in macOS 27.2, 7.3 GB of addresses).
  Its pointers have to be signed, or the checks left out.

So iOS 12 for a start, with Foundation as the aim, then daemon by daemon.

## Backends

### dynarmic

- An exclusive load or store that is not aligned raises no fault.
- A `DC ZVA` with an address in the middle of a block that is not mapped faults at the start of the block, on unicorn2
  at the address given.

### kvm

- See [backend/kvm/TODO.md](backend/kvm/TODO.md).

### hypervisor

- The store-exclusive limit that `backend/kvm/TODO.md` describes for 64-bit code.
