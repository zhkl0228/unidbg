# TODO

What is known to be missing, or to differ from a real device, by module. Checked in the code when it was written down:
take out what gets done, and add what a change leaves open.

## unidbg-api

- Without the thread dispatcher a thread of the guest never runs, so a call that waits for one waits for good. This
  includes `pthread_join`.

## unidbg-android

### System calls

- `timerfd` and `signalfd4` are not implemented.
- `epoll_pwait` throws with a signal mask, `epoll_ctl` with events like `EPOLLEXCLUSIVE`, and with `EPOLLET` for a file
  that is not a pipe, a socket pair, a TCP socket or an `eventfd`. `EPOLLPRI` is accepted and never reported.
- `select` and `pselect6` with `exceptfds` fail with `ENOMEM`.
- Without the thread dispatcher `poll` and `ppoll` report every file as ready, `select` ignores its timeout, and a read
  of a file with `O_NONBLOCK` waits where it would fail with `EAGAIN`.

### Pipes and sockets

- UDP sockets connect, tell their addresses and answer some `ioctl`s. `read`, `write`, `sendto` and `recvfrom` throw.
- The `ioctl`s for network interfaces, such as `SIOCGIFCONF` and `SIOCGIFADDR`, only work with a UDP socket. A TCP socket
  throws.
- `connect` of a TCP socket with `O_NONBLOCK` waits for the connection and returns 0, where it would fail with
  `EINPROGRESS`.
- `poll` and `epoll_wait` report the end of a TCP connection (`EPOLLRDHUP`) once all before it has been read, and one that
  was reset as readable only, without `EPOLLERR` and `EPOLLHUP`.
- `SO_RCVTIMEO` and `SO_SNDTIMEO` are accepted and ignored: a receive waits without a limit.
- A pipe or a socket pair takes any amount, so a write never waits and never fails with `EAGAIN`.
- A write to a closed pipe or socket fails with `EPIPE`, without the `SIGPIPE` before it.
- Java only tells by trying whether a TCP socket has input or a connection: each check of a waiting one takes 1 ms, in
  which no other thread of the guest runs.

### JNI

- Functions that are rarely called throw: search `DalvikVM` and `DalvikVM64` for `UnsupportedOperationException`.
- The memory of `ByteBuffer.allocateDirect` stays allocated until the emulator is closed, also when no reference to the
  buffer is left.
- With `ProxyClassFactory`, `ByteBuffer.allocateDirect` gives a buffer of the host, whose memory native code cannot reach:
  `GetDirectBufferAddress` logs a warning and returns `NULL`.

### Loading

- A symbol added with `registerSymbol` resolves the imports of other libraries, but `findSymbolByName` does not find it
  ([#694](https://github.com/zhkl0228/unidbg/pull/694)).
- Of the splits of an APK only `config.arm64_v8a.apk` and `config.armeabi_v7a.apk` are searched for libraries
  ([#730](https://github.com/zhkl0228/unidbg/pull/730)).
- `ApkFile.getPackageName` throws for an APK with the minimal `resources.arsc` that aapt2 writes for an app without
  resources ([#780](https://github.com/zhkl0228/unidbg/pull/780)).

## unidbg-ios

### System calls, 64-bit

- Not implemented: `bind`, `listen`, `accept`, `getsockname`, `getpeername`, `recvfrom`, `socketpair` and `poll`.
- `pipe` always fails with `EFAULT`.

### Threads

- A read of a TCP socket waits in Java, with the thread dispatcher too, and no other thread of the guest runs meanwhile.
  On Android it lets them run.
- A signal does not end the wait for a semaphore or a kevent: its handler runs, and the call goes on waiting.

## Backends

### dynarmic

- An exclusive load or store that is not aligned raises no fault.
- A `DC ZVA` with an address in the middle of a block that is not mapped faults at the start of the block, on unicorn2
  at the address given.

### kvm

- See [backend/kvm/TODO.md](backend/kvm/TODO.md).

### hypervisor

- The store-exclusive limit that `backend/kvm/TODO.md` describes for 64-bit code.
