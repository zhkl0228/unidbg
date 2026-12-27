---
name: unidbg-harness
description: Scaffold a unidbg harness that loads an Android .so or an iOS Mach-O/dylib/IPA and calls a native function, then patch the emulated environment (补环境) until it returns what the real device returns. Use when asked to emulate, call or "黑盒调用" a native function with unidbg, to write a unidbg harness or test for a target binary, or to fix a unidbg run that fails on a missing JNI method (UnsupportedOperationException with a signature), a file the target opens, a system property, a library function, an unhandled syscall, an ObjC message or an invalid memory access.
---

# unidbg harness and environment

Two jobs, in order:

1. **Scaffold**: a harness that builds the emulator, loads the target and calls one function with a real input.
2. **Patch the environment**: run, read the first failure, supply the one thing it asks for with a value taken from the real device, run again, until the output equals the device's output for the same input.

Platform details live in separate files. Read the one for the target before writing code:

- Android `.so` or program (ELF), from an APK or alone: [android.md](android.md)
- iOS Mach-O executable, dylib, framework or IPA: [ios.md](ios.md)

Both start with one line, `AndroidApp.open(file)` or `DarwinApp.open(file)`, which finds out from the file what to set up, and have the same `app.call("symbol", args...)` and `app.call(0x1234, args...)` for C functions.

## Before writing code: collect the facts

Ask for, or find, each of these. Do not guess them.

- **Platform and ABI.** `file libfoo.so` / `file Foo`. An APK's `lib/arm64-v8a` means 64-bit, `lib/armeabi-v7a` 32-bit; when both exist prefer 64-bit. iOS targets are almost always arm64.
- **The entry point.** One of: a JNI method (static `Java_...` export, or registered in `JNI_OnLoad` with `RegisterNatives`), an exported C symbol, an internal function at an offset, an ObjC method. Get the exact Java or ObjC signature from jadx / class-dump.
- **A reference sample.** At least one real input and the output the device produced for it, captured with Frida (see the platform file). This is the acceptance test: without it "it returned something" is not success.
- **Dependencies.** `readelf -d` (DT_NEEDED) or `otool -L` (LC_LOAD_DYLIB). System libraries come from the resolver; the app's own libraries must be loaded too.

## Choose the backend

Unicorn2 is the default. Another one is added to the builder, `AndroidApp.builder(file).addBackendFactory(new DynarmicFactory(true)).open()`. Backends trade hook support for speed:

| Backend | Factory | Host | Notes |
|---|---|---|---|
| Unicorn2 | `Unicorn2Factory` | any | Full support: code, block, read and write hooks, every trace, single step. Use it while patching the environment. |
| Dynarmic | `DynarmicFactory` | any | Faster. Everything but block hooks. About a third slower once the target has a handler for `SIGSEGV` or `SIGBUS`, which gets the registers of each fault. |
| Hypervisor | `HypervisorFactory` | macOS on Apple Silicon | 64-bit only, one per process. Fastest on a Mac. Everything but block hooks, within the limits below. |
| KVM | `KvmFactory` | Linux on arm64 with `/dev/kvm` | Everything but block hooks, within the limits below. 32-bit needs a host CPU that still runs AArch32. |

Java code that the native code called, a JNI patch or a hook callback, can call native code again, up to 64 calls within each other; on KVM it cannot.

Hypervisor and KVM trace with the CPU's own debug hardware:

- Each `traceRead` / `traceWrite` range takes one of a few hardware watchpoints and must lie in one aligned block of at most 2 GB: trace the buffer in question, not the whole address space.
- `traceCode` and most code hooks cost a VM exit per instruction, so give them a small range, or trace on Unicorn2 or Dynarmic. `traceKtr` does not.
- Hypervisor runs one instruction trace or code hook at a time, and has few breakpoints: past them `addBreakPoint` throws `UnsupportedOperationException: Max BKPs`.

The README's "Trace Limits by Backend" has the details and the costs.

Each factory takes `fallbackUnicorn`: `true` goes on to the next factory, and finally Unicorn2, when this one cannot be created. Patch the environment on Unicorn2, then switch for speed once the output matches.

## Where the harness goes and how to run it

Put the harness in the platform module's test tree, so it compiles against the working copy: `unidbg-android/src/test/java/<package>/` or `unidbg-ios/src/test/java/<package>/`. Keep the target binaries beside it under `src/test/resources/<package>/`, and do not commit third-party binaries. Paths in the harness are relative to the repository root. The file system of the target is in `~/.unidbg/rootfs` by default, where what the target has written stays for the next run: delete its directory for a fresh start, or name one with `setRootDir`.

Build once, export the classpath, then run with `java` from the repository root (shown for Android; use `unidbg-ios` for iOS):

```bash
mvn -q -pl unidbg-android -am test-compile dependency:build-classpath \
    -Dmdep.includeScope=test -Dmdep.outputFile="$PWD/target/cp-android.txt"
java -cp "unidbg-android/target/test-classes:unidbg-android/target/classes:$(cat target/cp-android.txt)" \
    com.example.FooHarness < /dev/null
```

After changing only the harness, rerun the `mvn` line (it recompiles what changed) and the `java` line. `-pl unidbg-android` without `-am` resolves `unidbg-api` from `~/.m2`, which is usually an older release, so keep `-am`. `< /dev/null` stops a forgotten debugger from waiting for console input forever.

## The patching loop

1. Run the harness with every log on (verbose JNI, verbose syscalls, file-open logging: see the platform file).
2. Read the **first** failure or the first suspicious line, not the last stack trace. Later errors are usually consequences. A call through `AndroidApp` or `DarwinApp` throws what failed first as the cause of its exception. The calls that take the emulator as an argument do not throw: unidbg logs a WARN and they return -1 (or a `null` object), and the harness fails later on that.
3. Classify it with the table below and patch that one thing.
4. Take the value from the device, and note where it came from in a comment next to it. The usual way is Frida: hook on the phone the same thing unidbg could not answer (the Java or ObjC method, the file open, the property, the libc function) and log what the device returns. Each platform file ends with the Frida snippets. `adb shell`, a file pulled from the phone, or the output of `getprop` / `sysctl` also count.
5. Run again. When it runs to the end, compare the output with the reference sample.

| Symptom in the log | What is missing | Where to patch |
|---|---|---|
| `UnsupportedOperationException: com/x/Y->m(...)` | a Java method, field or constructor the native code calls through JNI | the `AbstractJni` subclass (Android) |
| `handleInterrupt ...` with a non-zero `svcNumber` (not `0x80` on iOS), then an exception | Java code called from the emulation threw: a JNI patch, a hook callback | read that exception |
| `File opened '<path>' ... errno is 2`, or a file read and then the target takes another path | a file (`/proc/...`, the APK, app data, preferences) | an `IOResolver` |
| `The system call <name> is not implemented and fails with ENOSYS: NR=<n>, ...`, on iOS also `The trap <name> is not implemented ...` | an unimplemented syscall or Mach trap | a custom syscall handler |
| a property read that returns empty or the bundled image's value | an Android system property | `app.setPropertyProvider` |
| an ObjC message answered by a stub framework (`UIDevice`, `NSUserDefaults`) | a system value on iOS | a Substrate message hook, or a file |
| `load dependency libX.so failed` (INFO), then `libfoo.so calls bar, which no loaded library has` | a system library unidbg does not ship, or a function newer than the one it ships | a virtual module, or the app's own copy (Android) |
| a libc or framework call that returns the wrong thing | a library function | a hook that replaces it (Dobby, xHook, Substrate, FishHook) |
| `Invalid memory read/write (UC_ERR_READ_UNMAPPED ...)` | usually a null or fake value returned earlier, now dereferenced | find which earlier answer was wrong: PC and LR in the log name the module and offset |
| `The guest handles signal 11 with RX@0x...[libfoo.so]...: ...` | the target has a handler for faults (a crash reporter, a virtual machine that uses them, an anti-debug check), which runs instead of the call failing | when it was not on purpose, the rest of the line has the invalid access to follow; a crash reporter then goes on into its report |
| `Read memory failed: address=0x... (mirror::Class of com/x/Y+0x0)`, or a name like it in the parentheses | the native code reads the Java runtime's own structures, through a `jmethodID`, a `jfieldID` or a `jobject` | [android.md](android.md), "Structures of the Java runtime" |
| `The guest called Java, which cannot call the guest again on this backend: ...` | a JNI patch or a hook callback calls native code | another backend than KVM |
| `Dynarmic cannot decode the instruction at pc=...` | an instruction this backend does not run | another backend: Unicorn2 |
| runs to the end, output differs from the sample | an answer that was plausible but not the device's: an invented value, the time, a random number | compare every value the target read with the device's (Frida), and pin time and randomness |

Rules that keep the patching honest:

- **Patch only what a failure asks for.** Do not pre-fill "usual" Java methods, files or properties. Each patch states that the target reads this; a patch nobody reads is a false statement and hides what the target really needs.
- **Unknown stays loud.** In JNI overrides fall through to `super` for every signature not handled, which throws with the signature. In an `IOResolver`, return `null` for paths you do not handle. Never answer an unseen call with a placeholder (`null` object, `0`, empty string): the target takes it, goes down another path, and the failure moves somewhere unrelated or vanishes into a wrong result.
- **Values come from the device, not from imagination.** A made-up serial, model or signature still "works", then silently changes the output. If a value cannot be captured, say so instead of inventing one.
- **Pin time and randomness.** If the algorithm mixes in the time, a counter or random bytes, capture those in the same Frida session as the sample, and make the harness return them, so the output can be compared byte for byte.

## Diagnostics

- **Traces**: `emulator.traceCode(begin, end)`, `emulator.traceRead(begin, end)`, `emulator.traceWrite(begin, end)` with absolute addresses (`module.base + offset`), on every backend (see "Choose the backend" for the limits). `emulator.traceKtr(module, file)` records every instruction of a module to a KernelTrace `.ktr` file, much faster than `traceCode` prints them; call `stopTrace()` on the returned hook to finish the file.
- **Breakpoints**: `emulator.attach().addBreakPoint(module.base + offset)` stops in the console debugger (`bt` call stack, `mx0` / `mr0` memory at a register, `s` step, `c` continue, `help` for the rest). On 32-bit, add 1 to the offset of a Thumb function.
- **Other debuggers**: `emulator.attach(DebuggerType.GDB_SERVER)` or `LLDB_SERVER` (port 1234), `ANDROID_SERVER_V9_5` or `ANDROID_SERVER_V9_1` for IDA (port 23946). The target stops at its next instruction until the client connects, so use them only when somebody is there to connect.
- **Who called**: the WARN line of an unhandled syscall or a failed access carries `LR=` or `PC=` with `module+offset`; verbose file lines end with `from <module+offset>`. Open that offset in IDA or another disassembler to see what the target was doing.
- **Memory**: `UnidbgPointer.pointer(emulator, address)`, then `getByteArray`, `getString`; `Inspector.inspect(bytes, label)` prints a hex dump.

## Keep one run alive: MCP

Rerunning the harness is the default. Work in a live process instead when every question would cost another run: the output differs from the sample and a value has to be followed through registers and memory, a wild pointer has to be traced back, or the target takes long to load. The debugger starts an MCP server for that with the console command `mcp`, which a pipe can give it in place of `< /dev/null`. Run it in the background:

```bash
echo mcp | timeout 1800 java -cp "..." com.example.FooHarness > target/harness.log 2>&1
```

It answers once the log says `MCP server started on port 9239`. The harness decides what happens there:

- **Stop at a breakpoint**: `emulator.attach().addBreakPoint(module.base + offset)` before the call. The process ends when the program comes to its end, and the request that resumed it then gets no answer.
- **Call the function again with other inputs**: end the harness with an `McpToolkit` that has a tool for the call and `toolkit.run(emulator.attach())` (example in the README, "Custom MCP Tools"). The first tool runs once without parameters before the server starts. The process goes on until you kill it, by its pid.

No client setup is needed, each call is one POST:

```bash
curl -s http://localhost:9239/mcp -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_registers","arguments":{}}}'
```

`initialize` with `"params":{}` tells how the tools work together, `tools/list` has their arguments. What the harness itself prints is in the log, not in the answer. A person who wants the tools in their own client finds the setup in the README, "MCP Debugger".
