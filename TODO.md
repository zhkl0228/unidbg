# TODO

What is known to be missing, or to differ from a real device, by module. Checked in the code when it was written down:
take out what gets done, and add what a change leaves open.

## unidbg-api

- Without the thread dispatcher a thread of the guest never runs, so a call that waits for one waits for good. This
  includes `pthread_join`. On Android the log warns of it.

## unidbg-android

### System calls

- `timerfd` and `signalfd4` are not implemented.
- `epoll_pwait` throws with a signal mask, `epoll_ctl` with events like `EPOLLEXCLUSIVE`, and with `EPOLLET` for a file
  that is not a pipe, a socket pair, a TCP socket or an `eventfd`. `EPOLLPRI` is accepted and never reported.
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
  UDP socket is among the files, and a read of another file with `O_NONBLOCK` waits where it would fail with `EAGAIN`.
- Without the thread dispatcher a signal that `tgkill` sends, which is what `raise` does, is lost.
- `fork` fails with `ENOSYS`, or with a `ProgramRunner` works like `vfork`: the child runs on the memory of its parent, which
  goes on when the child calls `execve` or `_exit`. `getpid` gives the child the pid of its parent.
- A program that a `ProgramRunner` runs has ended before the parent goes on, so it gets no input that the parent writes
  later, as with `popen` for writing.
- `waitid` is not implemented.

### Pipes and sockets

- A connected UDP socket throws when it sends to another address than that of its peer, and one that joins a multicast
  group is told that it did, but gets nothing from it.
- `sendmsg` throws with control data, such as the descriptors of `SCM_RIGHTS`, and `recvmsg` never gives any. `sendmmsg`
  and `recvmmsg` are not implemented.
- Raw sockets, those for `IPPROTO_ICMP` and `shutdown` of a UDP socket throw.
- `SIOCGIFNETMASK`, `SIOCGIFMTU` and the requests about wireless networks, such as `SIOCGIWAP`, are not implemented.
- `connect` of a TCP socket with `O_NONBLOCK` waits for the connection and returns 0, where it would fail with
  `EINPROGRESS`.
- `poll` and `epoll_wait` report the end of a TCP connection (`EPOLLRDHUP`) once all before it has been read, and one that
  was reset as readable only, without `EPOLLERR` and `EPOLLHUP`.
- `SO_SNDTIMEO` is accepted and ignored.
- A pipe or a socket pair takes any amount, so a write never waits and never fails with `EAGAIN`.
- A write to a closed pipe or socket fails with `EPIPE`, without the `SIGPIPE` before it.
- Java only tells by trying whether a TCP socket has input or a connection: each check of a waiting one takes 1 ms, in
  which no other thread of the guest runs.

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
- Functions that a resolver picks (`STT_GNU_IFUNC`): the symbol gives the address of the resolver instead of that of the
  function, and `R_AARCH64_IRELATIVE` and `R_ARM_IRELATIVE` are left as they are. Thread local variables of ELF
  (`R_AARCH64_TLS_TPREL64`, TLS descriptors) are not relocated either, NDK libraries use `emutls` for them below API 29.
- System libraries newer than those of Android 6.0. The `libc.so` of Android 13 maps, and all of its relocations but one
  are known, but it does not start. It needs, besides the two kinds of symbols above, what the linker does for it: the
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

- `MRS` of an ID register, such as `MIDR_EL1` or `ID_AA64ISAR0_EL1`, which Linux answers for user code, is an undefined
  instruction, except on unicorn2.

### dynarmic

- An exclusive load or store that is not aligned raises no fault.
- A `DC ZVA` with an address in the middle of a block that is not mapped faults at the start of the block, on unicorn2
  at the address given.

### kvm

- See [backend/kvm/TODO.md](backend/kvm/TODO.md).

### hypervisor

- The store-exclusive limit that `backend/kvm/TODO.md` describes for 64-bit code.
