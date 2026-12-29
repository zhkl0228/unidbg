// Each of these needs something else of the system, Android or iOS: the library that the test loads next gets the number of those that
// failed.
let failures = 0;

function check(name, test) {
  try {
    const result = test();
    if (result === true) {
      return;
    }
    console.error(name + ": " + result);
  } catch (e) {
    console.error(name + ": " + (e.stack || e));
  }
  failures++;
}

const isDarwin = Process.platform === "darwin";
const libc = Process.getModuleByName(isDarwin ? "libSystem.B.dylib" : "libc.so");
const native = (name, result, args) => new NativeFunction(libc.getExportByName(name), result, args);
const sleep = native("usleep", "int", ["uint"]);
const me = Process.getCurrentThreadId();

check("process", () => Process.arch === "arm64" && Process.id === native("getpid", "int", [])());
if (!isDarwin) {
  check("main module", () => Process.mainModule.path === "/system/bin/app_process64");
  check("linker", () => Process.getModuleByName("linker64").enumerateSymbols().some(symbol => symbol.name === "__dl__ZL6solist" || symbol.name.startsWith("__dl__ZL6solist.")));
}
check("exports", () => libc.enumerateExports().length > 1000 && libc.findExportByName("missing") === null);
check("ranges", () => {
  const code = libc.getExportByName("open"), range = Process.findRangeByAddress(code);
  return range.protection === "r-x" && Process.enumerateRanges("r-x").some(other => other.base.equals(range.base)) && (isDarwin || range.file.path === Process.findModuleByAddress(code).path);
});
check("load", () => {
  const module = Module.load(isDarwin ? "/usr/lib/libz.1.dylib" : "libz.so");
  return new NativeFunction(module.getExportByName("zlibVersion"), "pointer", [])().readUtf8String().startsWith("1.");
});
check("scan", () => {
  const memory = Memory.alloc(Process.pageSize);
  memory.add(123).writeUtf8String("needle");
  const found = Memory.scanSync(memory, Process.pageSize, "6e 65 ?? 64 6c 65");
  return found.length === 1 && found[0].address.equals(memory.add(123));
});
check("callback", () => {
  const numbers = Memory.alloc(16);
  [4, 2, 3, 1].forEach((value, i) => numbers.add(i * 4).writeInt(value));
  native("qsort", "void", ["pointer", "size_t", "size_t", "pointer"])(numbers, 4, 4, new NativeCallback((a, b) => a.readInt() - b.readInt(), "int", ["pointer", "pointer"]));
  return [0, 1, 2, 3].map(i => numbers.add(i * 4).readInt()).join() === "1,2,3,4";
});
check("C module", () => {
  const module = new CModule("int twice(int x) { return x * 2; }"); // which is there as long as the variable
  return new NativeFunction(module.twice, "int", ["int"])(21) === 42;
});
check("bad access", () => {
  try {
    ptr(1).readU8();
    return "no error";
  } catch (e) {
    return e.message === "access violation accessing 0x1";
  }
});
check("exception handler", () => {
  let address = null;
  const memory = Memory.alloc(Process.pageSize);
  Process.setExceptionHandler(details => {
    if (details.type !== "access-violation" || !details.memory.address.equals(memory)) {
      return false;
    }
    address = details.memory.address;
    Memory.protect(memory, Process.pageSize, "rw-");
    return true;
  });
  Memory.protect(memory, Process.pageSize, "r--");
  new NativeFunction(libc.getExportByName("memset"), "pointer", ["pointer", "int", "size_t"], { exceptions: "propagate" })(memory, 7, 1);
  return address !== null && memory.readU8() === 7;
});
// Has the thread stop, until the handler of the script takes the register back.
function stopThread(set, unset, run) {
  const find = () => Process.enumerateThreads().find(thread => thread.id === me), stops = [];
  handleTrap = context => {
    stops.push(context.pc);
    unset(find());
  };
  set(find());
  const result = run();
  handleTrap = null;
  return [result, stops];
}

let handleTrap = null;
Process.setExceptionHandler(details => {
  if (handleTrap === null || details.type !== "breakpoint" && details.type !== "single-step") {
    return false;
  }
  handleTrap(details.context);
  return true;
});
check("hardware breakpoint", () => {
  const address = libc.getExportByName("abs"), abs = new NativeFunction(address, "int", ["int"], { exceptions: "propagate" });
  const [result, stops] = stopThread(thread => thread.setHardwareBreakpoint(0, address), thread => thread.unsetHardwareBreakpoint(0), () => abs(-5));
  return result === 5 && abs(-6) === 6 && stops.length === 1 && stops[0].equals(address) || result + " " + stops;
});
check("hardware watchpoint", () => {
  const memory = Memory.alloc(16), store = new CModule("void store(int *at, int value) { at[1] = value; }");
  const write = new NativeFunction(store.store, "void", ["pointer", "int"], { exceptions: "propagate" });
  const [, stops] = stopThread(thread => thread.setHardwareWatchpoint(1, memory.add(4), 4, "w"), thread => thread.unsetHardwareWatchpoint(1), () => write(memory, 7));
  write(memory, memory.add(4).readInt() + 1);
  return memory.add(4).readInt() === 8 && stops.length === 1 && stops[0].sub(store.store).toInt32() < 32 || memory.add(4).readInt() + " " + stops;
});
check("patch", () => {
  const code = Memory.alloc(Process.pageSize);
  Memory.patchCode(code, 8, writable => {
    const writer = new Arm64Writer(writable, { pc: code });
    writer.putLdrRegU64("x0", 42);
    writer.putRet();
    writer.flush();
  });
  return new NativeFunction(code, "int", [])() === 42;
});
check("hook of the linker", () => {
  let name = null;
  const dlopen = Module.getGlobalExportByName("dlopen"), library = isDarwin ? "/usr/lib/libsqlite3.dylib" : "libm.so";
  const listener = Interceptor.attach(dlopen, {
    onEnter(args) {
      name = args[0].readUtf8String();
    }
  });
  Interceptor.flush();
  new NativeFunction(dlopen, "pointer", ["pointer", "int"])(Memory.allocUtf8String(library), 2);
  listener.detach();
  return name === library;
});

const stop = Memory.alloc(4), rounds = Memory.alloc(4);
const code = new CModule(`
extern int usleep(unsigned int micros);
extern volatile int stop;
extern volatile int rounds;
static int next(int value) { return value + 1; }
void *run(void *arg) { while (!stop) { rounds = next(rounds); usleep(1000); } return arg; }
`, {
  usleep: libc.getExportByName("usleep"),
  stop,
  rounds
});
const thread = Memory.alloc(8), threads = Process.enumerateThreads().map(thread => thread.id);
native("pthread_create", "int", ["pointer", "pointer", "pointer", "pointer"])(thread, NULL, code.run, NULL);
sleep(20000);
const other = Process.enumerateThreads().find(thread => !threads.includes(thread.id));
check("threads", () => threads.includes(me) && !other.context.pc.isNull() && (isDarwin || other.entrypoint.routine.equals(code.run)));
check("stalker", () => {
  let calls = 0;
  Stalker.follow(other.id, {
    events: { call: true },
    onReceive(events) {
      calls += Stalker.parse(events).filter(event => event[0] === "call").length;
    }
  });
  sleep(50000);
  Stalker.unfollow(other.id);
  Stalker.flush();
  sleep(20000);
  return rounds.readInt() > 1 && calls > 0 || calls + " calls, " + rounds.readInt() + " rounds";
});
stop.writeInt(1);

let timers = 0;
setTimeout(() => timers++, 1);
Process.runOnThread(me, () => Process.getCurrentThreadId() === me).then(result => {
  if (result) {
    timers++;
  }
});

// Only once the script is loaded does the gadget keep the stalker out of its own code.
function followOwnCode() {
  let instructions = 0;
  const me = Process.getCurrentThreadId();
  Stalker.follow(me, {
    transform(iterator) {
      while (iterator.next() !== null) {
        instructions++;
        iterator.keep();
      }
    }
  });
  new NativeFunction(libc.getExportByName("atoi"), "int", ["pointer"], { traps: "all" })(Memory.allocUtf8String("12"));
  Stalker.unfollow(me);
  return instructions > 10;
}

Process.attachModuleObserver({
  onAdded(module) {
    if (module.name.startsWith("libfrida_target.")) {
      Interceptor.replace(module.getExportByName("count_failures"), new NativeCallback(() => {
        for (let i = 0; timers !== 2 && i < 100; i++) {
          sleep(1000); // during which the thread of the timers runs
        }
        check("own code", followOwnCode);
        return failures + (timers === 2 ? 0 : 100);
      }, "int", []));
    }
  }
});
