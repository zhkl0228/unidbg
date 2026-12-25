# TODO

What is known to be missing, or to differ from a real device, by module. Checked in the code when it was written down:
take out what gets done, and add what a change leaves open.

## unidbg-api

- Without the thread dispatcher a thread of the guest never runs, so a call that waits for one waits for good. This
  includes `pthread_join`. On Android the log warns of it.

## unidbg-android

### System calls

- The signal of a timer comes when the guest makes a system call or its threads wait. Code that does neither until the
  handler has run goes on for good.
- Timers throw with `CLOCK_TAI`, `clock_gettime` with the clock of a file, and `clock_nanosleep` with one that counts the
  time the guest runs.
- Without the thread dispatcher the signal mask of `ppoll`, `pselect6` and `epoll_pwait` has no effect.
- `/proc/self/task/<tid>/comm` does not exist, so `pthread_setname_np` fails for a thread that is not the one that calls.
- `epoll_ctl` throws with events like `EPOLLEXCLUSIVE`, and with `EPOLLET` for a file that is not a pipe, a socket or one
  of `eventfd`, `timerfd` and `signalfd`. `EPOLLPRI` is accepted and never reported.
- `select` and `pselect6` with `exceptfds` fail with `ENOMEM`.
- `chdir`, `symlinkat` and `linkat` are not implemented, and `getcwd` gives `.` instead of a path.
- The permissions, the owner and the number (`st_ino`) that a file has for the guest last as long as the emulator. The file
  on the host keeps its own permissions, and the guest, which is root, may read and write every file whatever they are.
- `mkdir`, `rename` and `open` with `O_CREAT` make the parents of the path too, where a device fails with `ENOENT`: the
  root directory does not have all the directories that a device has.
- `fallocate` only makes a file longer. The other modes, such as `FALLOC_FL_PUNCH_HOLE`, fail with `EOPNOTSUPP`.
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
- `recvfrom` and `recvmsg` of an empty pipe wait for input, where they would fail with `ENOTSOCK`.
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
- System libraries newer than those of Android 6.0. The `libc.so` of Android 13 maps, and all of its relocations are
  known, so that a function like `strlen` runs, but it does not start. It needs what the linker does for it: the
  functions of `ld-android.so`, `__loader_shared_globals`, and the thread structures of the main thread with the TLS
  slots of bionic. After that come `scudo`, the allocator, which reserves gigabytes of addresses, the properties, which
  are a directory since Android 7, and `ThreadJoin` for the version. Until then a call of a function that Android 6.0
  does not have fails with its name, and a virtual module can provide it.
  Asked for in [#405](https://github.com/zhkl0228/unidbg/issues/405) (API 26),
  [#733](https://github.com/zhkl0228/unidbg/issues/733) (Android 13) and
  [#735](https://github.com/zhkl0228/unidbg/issues/735) (API 36).

## unidbg-ios

### System calls, 64-bit

- Not implemented: `bind`, `listen`, `accept`, `getsockname`, `getpeername`, `recvfrom`, `socketpair` and `poll`.
- `pipe` always fails with `EFAULT`.
- `stat` gives neither the permissions, the owner nor the flags that `chmod`, `chown` and `chflags` keep of a file, counts
  `st_blocks` in pages where they are of 512 bytes, and gives all files the same `st_ino`.

### Libdispatch and system services

- Without the thread dispatcher no thread runs the blocks of a global queue. With it nothing limits how many threads there
  are at a time: the kernel has a limit.
- `dispatch_sync` does not wait for the blocks that are on the queue before it: `LibDispatchPatcher` makes every queue
  look empty to it.
- A kqueue takes of the timers only those of libdispatch, no signal, and never reports a mach port, so that a dispatch
  source for one stays silent.
- Launchd knows the notification center and the system log only, and of these nothing but the messages in
  `mach_msg_trap`. `NSFileCoordinator` does nothing, by a default in `.GlobalPreferences.plist`, as there is no
  `filecoordinationd`.
- All mach ports have the same name, 0x88, except those of `mach_port_construct`.

### Threads

- A read of a TCP socket waits in Java, with the thread dispatcher too, and no other thread of the guest runs meanwhile.
  On Android it lets them run.
- A signal does not end the wait for a semaphore or a kevent: its handler runs, and the call goes on waiting.
- A signal that comes while it is blocked is not delivered once it is unblocked. On Android it is.

## Backends

### dynarmic

- An exclusive load or store that is not aligned raises no fault.
- A `DC ZVA` with an address in the middle of a block that is not mapped faults at the start of the block, on unicorn2
  at the address given.

### kvm

- See [backend/kvm/TODO.md](backend/kvm/TODO.md).

### hypervisor

- The store-exclusive limit that `backend/kvm/TODO.md` describes for 64-bit code.
