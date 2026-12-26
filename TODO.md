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

- What newer systems added to Foundation is in the stand-in for `UIKit`, so a program without that has none of it:
  - A timer of `+[NSTimer timerWithTimeInterval:repeats:block:]` crashes when it fires, and
    `scheduledTimerWithTimeInterval:repeats:block:` is missing.
  - `-[NSKeyedArchiver initRequiringSecureCoding:]` gives nil, `archivedDataWithRootObject:requiringSecureCoding:error:` is
    missing, and `-[NSDateFormatter setLocalizedDateFormatFromTemplate:]` does nothing, which leaves an empty format.
  - `isOperatingSystemAtLeastVersion:` is true for any version, although `operatingSystemVersion` is 7.1.2, and
    `isLowPowerModeEnabled` is true.
  - Of the constant literals `@2` has the `boolValue` NO and throws for `doubleValue`, and `@1.5` crashes, as there is no
    `NSConstantDoubleNumber`.
- `SystemConfiguration`: every host is reachable over the mobile network and is an address of the device at once
  (`IsWWAN` and `IsLocalAddress`). `SCNetworkReachabilitySetCallback` calls back before it returns, not when the target is
  scheduled, and crashes when the callback is taken away with NULL. `SCNetworkReachabilityCreateWithAddress` gives a
  string. The dictionary of `CNCopyCurrentNetworkInfo` compares its keys by address, so `@"SSID"` finds nothing. The
  functions of `SCDynamicStore` that Foundation uses are missing. `Network` has no `nw_path_monitor` that ever reports.
- `UIKit`: the device says that it is an iPad, as `UIUserInterfaceIdiomPhone` is 1 instead of 0, and the values of
  `UIAccessibilityContrast` and `UIUserInterfaceLevel` are one too high too. The screen has 768 x 1024 points at a scale of
  1, where the iPhone 5s that the other answers tell of has 320 x 568 at 2. `beginBackgroundTaskWithExpirationHandler:`
  and `beginGeneratingDeviceOrientationNotifications` throw, `UIPasteboard` is missing, a `UIColor` forgets its color, and
  `+[UIImage imageWithContentsOfFile:]` crashes when there is no such file.
- `CoreGraphics`: `CGRectEqualToRect` is always true and `CGColorEqualToColor` always false. The objects are no CF
  objects, so `CFRetain` crashes. `CGContextDrawImage` copies the whole image as RGBA, whatever the rectangle, the format
  and the size of the bitmap are, and so writes past the end of a smaller one. `CGImageRelease`, `CGRectNull` and all of
  the transforms and paths are missing.
- `IOKit` is empty. `libMobileGestalt` uses 32 of its functions and `Foundation` 5. `MGCopyAnswer` knows `ProductType`,
  `ProductVersion` and `DeviceClass`, but crashes for `UniqueDeviceID`, `SerialNumber`, `WifiAddress` and
  `UserAssignedDeviceName`, for which it asks a helper.
- `CoreMedia`: `CMTimeMake` and `CMTimeMakeWithSeconds` leave the result as it was, since they take it for an argument, and
  `CMTimeGetSeconds` drops the fraction. The other functions for a `CMTime` are missing.
- `CoreTelephony`: the codes of the carrier are the texts "MCC" and "MNC". Only its name can be set from outside.
- `JavaScriptCore` has no `JSContext`: a script gives nil.

Not worth it as long as nothing asks for them: `AppKit`, `AVFoundation`, `CoreData` and `CoreText`, which hold a few
classes or names each, and the private frameworks. But for `CoreServicesInternal`, which is that of iOS 7.1, these are
empty, and of the libraries here only `liblockdown` uses one: two functions of `MobileKeyBag`.

## Backends

### dynarmic

- An exclusive load or store that is not aligned raises no fault.
- A `DC ZVA` with an address in the middle of a block that is not mapped faults at the start of the block, on unicorn2
  at the address given.

### kvm

- See [backend/kvm/TODO.md](backend/kvm/TODO.md).

### hypervisor

- The store-exclusive limit that `backend/kvm/TODO.md` describes for 64-bit code.
