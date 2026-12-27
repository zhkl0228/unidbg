# iOS targets

Read [SKILL.md](SKILL.md) first: the patching loop and its rules apply here.

unidbg emulates arm64 iOS on the system libraries of iOS 7.1.2, among them Foundation, `CFNetwork` and `Security`, with stub `UIKit` and other frameworks, and implements the BSD syscalls and Mach traps itself. The Objective-C runtime (`libobjc` of iOS 15.4) and the Swift libraries are newer, so binaries linked for iOS 13 and later load too, in Swift as well as in Objective-C, with async functions, actors, `Logger`, regular expressions, `Combine`, `CryptoKit` and most of what Foundation has got for Swift since; the rest of the system stays 7.1, and a method or function added since then is there only if a stub provides it. What the cryptographic libraries of 7.1.2 calculate wrong on the device too, such as the wrapping of a key with an own IV, is corrected. An offset to hook inside `libobjc` has to come from the one that is loaded, not from that of 7.1.2. 32-bit iOS is barely usable: the ObjC bootstrap, the hook library and the class dumper exist only for arm64. Use 64-bit.

## Choose how to load

- **The IPA** (`IpaLoader64`): the app executable with its frameworks, Info.plist, bundle and home directory, and its initializers run as on launch. Use it when the target is in the app executable or needs the app's own frameworks and bundle.
- **One binary** (`DarwinEmulatorBuilder`): a dylib, a framework binary or a command-line executable on its own. Faster to set up; the target sees no app bundle.

## Scaffold: an IPA

```java
package com.example;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.ios.ipa.*;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcClass;

import java.io.File;

public class FooHarness implements EmulatorConfigurator {

    private final Emulator<DarwinFileIO> emulator;
    private final ObjC objc;

    FooHarness() {
        IpaLoader loader = new IpaLoader64(new File("unidbg-ios/src/test/resources/com/example/Foo.ipa"), new File("target/rootfs/foo"));
        LoadedIpa ipa = loader.load(this);
        emulator = ipa.getEmulator();
        ipa.callEntry();                  // main(): the stub UIApplicationMain; see below
        objc = ObjC.getInstance(emulator);
    }

    @Override
    public void configure(Emulator<DarwinFileIO> emulator, String executableBundlePath, File rootDir, String bundleIdentifier) {
        // Before any library loads: file resolvers, hook listeners, switches.
        emulator.getSyscallHandler().setEnableThreadDispatcher(true);
        emulator.getSyscallHandler().setVerbose(true);  // logs file opens and stats, Mach port operations
    }

    @Override
    public void onExecutableLoaded(Emulator<DarwinFileIO> emulator, MachOModule executable) {
        // The app is mapped and bound; its +load methods and initializers have not run yet: hook here what they call.
    }

    String sign(String input) {
        ObjcClass signer = objc.getClass("FooSigner");
        return signer.callObjc("signWithString:", objc.newString(input)).toNSString().getString();
    }

    public static void main(String[] args) throws Exception {
        FooHarness harness = new FooHarness();
        System.out.println(harness.sign("reference input"));
        harness.emulator.close();
    }
}
```

- The app is found as the first `Payload/<name>.app/` in the IPA. The root directory is `rootDir/<CFBundleVersion>`; the bundle lives at `/var/containers/Bundle/Application/<UUID>/<name>.app` and the home directory at `/var/mobile/Containers/Data/Application/<UUID>`, with UUIDs derived from the bundle, so they stay the same from run to run.
- `callEntry()` runs `main()`. The stub `UIApplicationMain` creates the app delegate, and calls `application:didFinishLaunchingWithOptions:` only after `ipa.setCallFinishLaunchingWithOptions(true)`. Skip `callEntry()` when the target does not depend on what launching sets up.
- Device values the stub `UIDevice` reports reach the app through `callEntry`: `ipa.setSystemVersion("16.6")`, `setModel`, `setName`, `setIdentifierForVendor`, `setAdvertisingIdentifier`, `setCarrierName`, called before `callEntry()`.
- The iOS version is 7.1.2 unless you set the device's: `((MachOLoader) emulator.getMemory()).setSystemVersion("16.6")` before the target is loaded, for an IPA in `EmulatorConfigurator.configure`, since initializers ask too (`ipa.setSystemVersion` is the same, but comes after them). `UIDevice`, `NSProcessInfo`, `SystemVersion.plist`, `sysctlbyname("kern.osproductversion")` and `@available` / `#available` all answer with it, and what newer systems do differently is done from that version on, such as the `description` of `NSData`. The libraries stay those of iOS 7.1, except for `libobjc` (iOS 15.4), `libc++` (LLVM 23), `zlib` (1.2.12), and what was added of the C functions that came until iOS 18, such as `clock_gettime`, `openat`, `os_sync_wait_on_address` and `dispatch_block_create`, and of CoreFoundation, Foundation and Security: a target that is told a newer version takes the way that may call what they do not have.
- A custom syscall handler needs a subclass of `IpaLoader64` overriding `createEmulator` (see "Syscalls and Mach traps").

## Scaffold: one binary

```java
Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit()
        .addEnv("CFFIXED_USER_HOME=/var/mobile")      // addEnv first: the setters below return the base builder
        .setProcessName("Foo")
        .setRootDir(new File("target/rootfs/foo"))
        .build();
Memory memory = emulator.getMemory();
memory.setLibraryResolver(new DarwinResolver());     // before anything loads
emulator.getSyscallHandler().setEnableThreadDispatcher(true);
emulator.getSyscallHandler().setVerbose(true);
memory.addHookListener(new SymbolResolver(emulator)); // only without the thread dispatcher: runs the blocks of dispatch_group_async at once
Module module = emulator.loadLibrary(new File("unidbg-ios/src/test/resources/com/example/libfoo.dylib"));
```

A dylib is loaded behind a small bootstrap executable. If the dylib links `libobjc` or a framework, Foundation, UIKit, CoreFoundation, Security and the other common frameworks are loaded with it. For a plain C or C++ dylib they are not, which is faster: call `((MachOLoader) memory).setObjcRuntime(true)` before loading it if the harness needs classes such as `NSString` all the same. An executable (`MH_EXECUTE`) loads as itself. For a `.framework` directory there is also `BundleLoader`.

Like dyld, the loader keeps one image per install path: a file whose `LC_ID_DYLIB` is that of a loaded library, such as your own copy of CydiaSubstrate or libobjc, gives the loaded one (INFO `... is not loaded from ...`).

Libraries that the target needs besides those of the system are looked for where its run paths (`@rpath`, `@loader_path`, `@executable_path`) say, so keep the folders as they are in the app. One that is not found is an INFO line (`load dependency ... failed`), and WARN `The initializers of ... are not called` names the symbols that are missing for it: supply the library, or a `HookListener` for the symbols; `memory.load(file, true)` runs the initializers all the same.

## Call

```java
Number ret = module.findSymbolByName("_foo_encrypt").call(emulator, "input", 5); // C: Mach-O names start with "_"

ObjC objc = ObjC.getInstance(emulator);
ObjcClass cls = objc.getClass("FooSigner");                    // throws when missing; objc.lookUpClass returns null
ObjcObject signer = cls.callObjc("alloc").callObjc("initWithKey:", objc.newString("k"));  // or cls.callObjc("sharedInstance")
String out = signer.callObjc("signWithString:", objc.newString("input")).toNSString().getString();
byte[] raw = signer.callObjc("signData:", objc.newData(bytes)).toNSData().getBytes();
long count = signer.callObjcLong("count");                     // integers and BOOL: callObjcInt / callObjcLong
```

- A Java `String` argument is a C string (`char *`), not an `NSString`: wrap it with `objc.newString`. `objc.newData(bytes)` makes an `NSData`.
- `objc.newString` / `objc.newData` return argument wrappers. To send one of them a message, wrap its pointer: `ObjcObject.create(emulator, string.getPointer()).callObjc("uppercaseString")`.
- There is no `NSDictionary` wrapper: build one with `objc.getClass("NSMutableDictionary").callObjc("dictionary")` and `call("setObject:forKey:", value, key)`, read it with `callObjc("objectForKey:", key)`.
- A block argument, such as a completion handler, is a `NSBlock` that Java implements: `objc.newBlock((emu, args) -> { ObjcObject data = ObjcObject.create(emu, args.getPointerArg(1)); ...; return 0; })`. Argument 0 is the block itself, its own start at 1. The block may be called after the method returned, on another thread of the guest.
- Results come from the integer register: methods returning `float`, `double` or a struct are not read correctly this way.
- **Variadic functions and methods** (`stringWithFormat:`, `NSLog`, `printf`) cannot be called from the harness: on arm64 Apple platforms variadic arguments go on the stack, and the harness passes them in registers. `[NSString stringWithFormat:@"%@-%@", a, b]` called this way gives `(null)-(null)`.
- Selectors and ivars of a class: `ClassDumper.getInstance(emulator).dumpClass("FooSigner")` prints its definition.

## The environment

### ObjC methods

The target asks the system or the app through ObjC: `UIDevice`, `NSBundle`, `NSUserDefaults`, `NSProcessInfo`, its own classes. Trace every message the emulated code sends, with the caller (the ObjC counterpart of Android's verbose JNI log):

```java
HookLoader.load(emulator).hookObjcMsgSend((emu, systemClass, className, cmd, lr) -> {
    System.out.printf("[%s %s] from %s%n", className, cmd, lr); // className can be null
    return false; // false: send it; true: skip it
});
```

`systemClass` tells a system class from the app's; filter on `lr` (the module in it) to keep only the target's messages. An exception thrown in such a callback shows as a WARN with a non-zero `svcNumber`, followed by the exception.

Replace one with Substrate. The return value is a pointer, so create the object first, owned (`alloc` + `init...`), outside the hook:

```java
ISubstrate substrate = Substrate.getInstance(emulator);
ObjcObject version = objc.getClass("NSString").callObjc("alloc").callObjc("initWithUTF8String:", "16.6"); // [UIDevice currentDevice].systemVersion on the device
substrate.hookMessageEx(objc.getClass("UIDevice"), objc.registerName("systemVersion"), new ReplaceCallback() {
    @Override
    public HookStatus onCall(Emulator<?> emulator, HookContext context, long originFunction) {
        return HookStatus.LR(emulator, UnidbgPointer.nativeValue(version.getPointer())); // return without running the original
    }
});
```

For a class method (`+[Foo sharedInstance]`) hook `cls.getMeta()`. `HookStatus.RET(emulator, originFunction)` runs the original after you read the arguments (`context.getPointerArg(2)` is the first argument after `self` and `_cmd`).

The stub frameworks answer with fixed values unless replaced: `UIDevice` reports model "iPhone", an all-zero `identifierForVendor`; the screen is that of an iPhone 5s, 320 x 568 points at a scale of 2; the advertising identifier is `00000000-1111-0000-1111-000000000000`; the device is in a WiFi network (see "The network"); the carrier is 中国联通, with the codes 460 and 01 (`[[[CTTelephonyNetworkInfo alloc] init] subscriberCellularProvider]` always gives the same `CTCarrier`, whose properties can be set). Give the ones the target reads the device's values.

### Device identity: MobileGestalt, IOKit and entitlements

`MGCopyAnswer` and the functions of `IOKit` answer from the registry of an iPhone 5s (`iPhone6,2`) with iOS 7.1.2, a complete dump with the serial number, the `UniqueChipID` and the addresses of that device, so `UniqueDeviceID` is a real one. Only what the dump does not tell is made up: IMEI 888888888888888, and the WiFi network "SSID". Everybody who uses unidbg has the same identity: give the target that of the device it is registered with when a server looks at it. The registry is two property lists that the target opens as files, in the format of `ioreg`, so those of the device can take their place unchanged:

```bash
ioreg -a -l -i -w0 -p IOService > IOService.plist        # on the jailbroken device
ioreg -a -l -i -w0 -p IODeviceTree > IODeviceTree.plist
```

```java
emulator.getSyscallHandler().addIOResolver((emu, path, oflags) -> {
    String folder = "/System/Library/Frameworks/IOKit.framework/";
    if (path.equals(folder + "IOService.plist") || path.equals(folder + "IODeviceTree.plist")) {
        return FileResult.<DarwinFileIO>success(new SimpleFileIO(oflags, new File("dump", path.substring(folder.length())), path));
    }
    return null;
});
```

To change only a number, edit a copy of the ones in `unidbg-ios/src/main/resources/ios/7.1/System/Library/Frameworks/IOKit.framework/`. Binary property lists are read as well, and faster. In `IODeviceTree.plist`, `device-tree` has the serial number (`IOPlatformSerialNumber`), its entry `chosen` has `unique-chip-id` and the addresses of WiFi and Bluetooth, its entry `baseband` the IMEI (`device-imei`). `UniqueDeviceID` is computed from them as on a device. The name that the user gave the device is in `/Library/Preferences/SystemConfiguration/com.apple.mobilegestalt.plist`. What none of these has, such as the ICCID, takes a hook of `MGCopyAnswer`, which returns an object that the caller releases. Hook it with Substrate, not with Dobby: the function has two instructions only, and the patch of Dobby overwrites the one after it, which it calls, so the original never returns.

An app gets nothing for **protected keys**, such as `UniqueDeviceID`, `SerialNumber` and `WifiAddress`: `MGCopyAnswer` gives NULL, as on a device. Which ones a process may know is a matter of its entitlements:

- A program that is signed with entitlements, such as `mobileactivationd`, brings them along: load the executable, and it gets the keys that its `com.apple.private.MobileGestalt.AllowedProtectedKeys` lists.
- To load only a library of such a program, or to allow more, override `getEntitlements` of the syscall handler (see "Syscalls and Mach traps") and return the property list: `codesign -d --entitlements - --xml <file>` prints that of an executable.
- For a program that runs outside of a sandbox override `isSandboxed` to return `false`: then there are no protected keys, and `sandbox_check` allows everything.

`csops` and `xpc_copy_entitlement_for_self` tell of the same entitlements.

### C functions

```java
ISubstrate substrate = Substrate.getInstance(emulator);
substrate.hookFunction(module.findSymbolByName("_SecItemCopyMatching"), new ReplaceCallback() { ... });  // inline, every caller

IFishHook fishHook = FishHook.getInstance(emulator);
fishHook.rebindSymbolImage(module, "_sysctlbyname", new ReplaceCallback() { ... });   // only the calls of one image
```

### Files

`emulator.getSyscallHandler().setVerbose(true)` prints opens and stats:

```
File opened '/etc/master.passwd' with oflags=0x0 from RX@0x100481230[libsystem_kernel.dylib]0x19230
File stat '/Library/Managed Preferences' errno is 2 from RX@0x1009ee488[CoreFoundation]0x46488
```

An `IOResolver<DarwinFileIO>`, registered in `configure` (or before loading), answers them; it works as on Android (see [android.md](android.md), "Files"), with the classes of `com.github.unidbg.ios.file`: `ByteArrayFileIO(oflags, path, bytes)`, `SimpleFileIO(oflags, file, path)`, `DirectoryFileIO(oflags, path, dir)`. Files placed under the root directory at the same path are served too.

- **`NSUserDefaults`** of the app: `emulator.getSyscallHandler().addIOResolver(new NSUserDefaultsResolver(bundleIdentifier, map))` serves `Library/Preferences/<bundle id>.plist` from a `Map<String, Object>` (dump the device's with Frida, below).
- **The iOS version** follows `setSystemVersion` (see above), and with it go the number of the build (`SystemVersion.plist`, `kern.osversion`), the release of the kernel (`kern.osrelease`, `uname`) and the version of `CFNetwork`, so the User-Agent of `NSURLSession` (and the form of `Accept-Language`, which is another one since iOS 15): they are in `unidbg-ios/src/main/resources/ios/releases.txt`. Override `getBuildVersion` of the syscall handler for another build of the same version, and `getKernelVersion` when the target reads `kern.version`: its date and the number of xnu stay those of 7.1.2. `Foundation` goes by the version as well: `[NSURL URLWithString:@"https://a.b/c d"]` is nil below 17.0, and `https://a.b/c%20d` from there on if the target was built with the SDK of iOS 17, which its load commands tell.
- **Language and region** are those of Java: `Locale.getDefault()` gives `AppleLanguages` ("zh-Hans-CN"; "zh-Hans" before iOS 9) and `AppleLocale` ("zh_CN"), and with them `Accept-Language` of requests, the localization that the bundle of an app takes, the texts of errors (`localizedDescription`) and all formats. Call `Locale.setDefault(Locale.SIMPLIFIED_CHINESE)` before the emulator is made to have what a device in China sends. The frameworks have English and Chinese texts only, and use Chinese ones, as on a device, only for an app that has a Chinese localization itself: a library in a harness gets English.
- **The keychain** is the file `private/var/Keychains/keychain-2.plist` under the root directory, one array of items for each class with the attributes by the names that `Security` has for them (`acct`, `svce`, `agrp`, `v_Data`). It stays from run to run, and is read when the target first asks for an item: let it save one, and edit the file to give it the items of the device. A process sees the items of its access groups only, those of `keychain-access-groups` and `application-identifier` in its entitlements; without entitlements the group is `unidbg`. The user, whom `LAContext` asks as well, agrees to everything, so that an item with an access control is found at once. A key of the Secure Enclave is there too, and is as little exported as on a device.

### Syscalls and Mach traps

A syscall unidbg does not implement fails with `ENOSYS`, and a Mach trap with `KERN_INVALID_ARGUMENT`, and the target goes on. A WARN has its name and number, what the target gave it, and in `LR` the code that made it:

```
WARN [com.github.unidbg.unix.UnixSyscallHandler] - The system call <name> is not implemented and fails with ENOSYS: NR=<n>, arguments=[...], LR=...
WARN [com.github.unidbg.ios.DarwinSyscallHandler] - The trap <name> is not implemented and fails with KERN_INVALID_ARGUMENT: NR=-<n>, LR=...
```

`NR` comes from `x16`: a positive one is a BSD syscall, a negative one a Mach trap (`-31` is `mach_msg_trap`); the names are in `unidbg-ios/src/main/resources/ios/syscalls.txt`. Other WARNs of this kind: a call that is for the whole system, such as `mount` or `reboot`, "fails with EPERM, as for an app", one that would start another program or process (`fork`, `posix_spawn`) fails as in the sandbox, and one that is given an address without memory "fails with EFAULT", which some libraries do on purpose to find out what is mapped. A WARN `handleInterrupt ...` has the exception that a call or one of unidbg's own trampolines threw: read what follows it. An unknown `sysctl` is an INFO `sysctl number=[...], ..., name=...` and fails with `ENOENT`, as on a device: the 240 of iOS 7.1.2 on an iPhone 5s are in `unidbg-ios/src/main/resources/ios/sysctls.txt`; an unknown Mach message is a WARN `mach_msg_trap header=...`.

Handle one that is missing in a syscall handler of your own: override `handleSyscall`, which runs before the built-in ones (`handleUnknownSyscall` only for those that are not in the big switch). Give the result with `returnResult(emulator, result)` and return `true`: 0 or more, or for an error a negative errno of `UnixEmulator`, such as `-UnixEmulator.ENOENT`, which it translates to the number of Darwin. The `sysctl` values that differ between devices have their own methods (`getHwMachine()` "iPhone6,2", `getHwModel()` "N53AP", `getKernelVersion()`, `getKernelOsRelease()`, `getBuildVersion()`, `getHwNcpu()` and more); change another, such as `hw.memsize`, by intercepting `sysctl` (NR 202):

```java
class FooSyscallHandler extends ARM64SyscallHandler {   // com.github.unidbg.ios.ARM64SyscallHandler
    FooSyscallHandler(SvcMemory svcMemory) {
        super(svcMemory);
    }

    @Override
    protected String getHwMachine() {
        return "iPhone14,5"; // sysctl hw.machine on the device
    }

    @Override
    protected boolean handleSyscall(Emulator<?> emulator, int NR) {
        switch (NR) {
            case 142: { // a syscall the target makes, gethostuuid: answer as the device does
                returnResult(emulator, 0);
                return true;
            }
        }
        return super.handleSyscall(emulator, NR);
    }
}
```

Plug it in through the emulator, which the builder cannot do:

```java
Emulator<DarwinFileIO> emulator = new DarwinARM64Emulator("Foo", new File("target/rootfs/foo"), Collections.emptyList(), "CFFIXED_USER_HOME=/var/mobile") {
    @Override
    protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
        return new FooSyscallHandler(svcMemory); // runs in the super constructor: no fields of the harness yet
    }
};
```

For an IPA, override `createEmulator` in a subclass of `IpaLoader64` and return such an emulator, passing `executableBundlePath` as the process name and `getEnvs(rootDir)` as the environment.

### The network

TCP and UDP sockets of the target are real ones of the host: what it sends leaves the machine, and an answer has to come from the peer. That goes for `NSURLConnection` and `NSURLSession` as well, which make their requests as on iOS 7.1.2: HTTP/1.1, TLS up to 1.2, no App Transport Security. Their delegates and completion handlers need the thread dispatcher, and a run loop that runs for a connection of the main thread. To keep a connection from being made, answer `connect` (98, and 409 for `connect$NOCANCEL`) and `connectx` (447) with `-UnixEmulator.ECONNREFUSED`.

The certificates that the system trusts are those that Java trusts by default. To have it trust another one, such as that of a proxy, put it into a copy of `lib/security/cacerts` of the JDK with `keytool -importcert`, and start Java with `-Djavax.net.ssl.trustStore=<file> -Djavax.net.ssl.trustStorePassword=changeit`. A target that pins its certificates refuses it all the same.

The device has the interfaces `lo0` and `en0`, which has the address with which the host reaches the internet, and is in the WiFi network "SSID" with the BSSID `00:00:00:00:00:01`: `SCNetworkReachabilityGetFlags` gives 2 for other hosts, `nw_path_monitor` a satisfied path over `en0`. Override `getNetworkInterfaces` of the syscall handler for others:

```java
@Override
public List<DarwinInterface> getNetworkInterfaces() throws IOException {
    int flags = DarwinInterface.IFF_UP | DarwinInterface.IFF_BROADCAST | DarwinInterface.IFF_RUNNING | DarwinInterface.IFF_SIMPLEX | DarwinInterface.IFF_MULTICAST;
    return Arrays.asList(
            new DarwinInterface("lo0", 1, DarwinInterface.IFF_UP | DarwinInterface.IFF_LOOPBACK | DarwinInterface.IFF_RUNNING, 16384, new byte[0], new DarwinInterface.Address(InetAddress.getByName("127.0.0.1"), 8)),
            new DarwinInterface("en0", 8, flags, 1500, new byte[]{2, 0, 0, 0, 0, 0}, new DarwinInterface.Address(InetAddress.getByName("192.168.1.23"), 24)));
}
```

What `SCDynamicStore` and `CFNetworkCopySystemProxySettings` tell comes from `getDynamicStore()` of the syscall handler. `set` changes a value of it at any time, and the target gets the notifications that it asked for:

```java
Map<String, Object> proxies = new HashMap<>();
proxies.put("HTTPEnable", 1);
proxies.put("HTTPProxy", "192.168.1.2");
proxies.put("HTTPPort", 8080);
proxies.put("HTTPSEnable", 1);
proxies.put("HTTPSProxy", "192.168.1.2");
proxies.put("HTTPSPort", 8080);
((ARM64SyscallHandler) emulator.getSyscallHandler()).getDynamicStore().set("State:/Network/Global/Proxies", proxies);
```

### Swift

A Swift target that jumps to the address 0, or reads from a low one inside of `libswiftCore` (`swift_getWitnessTable` and the like), uses a symbol that no library here has. Code behind `#available` goes by `setSystemVersion`, so a lower version may avoid it. Otherwise find the symbol: `nm -m` of the target names what it takes from each library, and `unidbg-ios/src/main/native/ios/swift/exports.py <library>` lists what the one here misses. Hook the function of the target that uses it, if the result does not need it.

`CryptoKit` is built from `swift-crypto` and gives the results and errors of a device. A key of its `SecureEnclave` is an ordinary one: the stored form of a key that a device made cannot be read here, so let the target make a new one.

### Threads and dispatch queues

Keep `setEnableThreadDispatcher(true)`: without it neither a thread the target starts nor a block it sends to a global queue ever runs. With it both run while the function that is called waits, as for a semaphore, or in turns with it once it has run for 100 ms, and go on with the next call. `dispatch_sync` waits for what is on the queue before it, but runs its block at once when the queue is the main one, or without the dispatcher. Blocks sent to dispatch queues can also be steered:

```java
HookLoader.load(emulator).hookDispatchAsync((emu, dq, fun, isBarrierAsync) -> DispatchAsyncCallback.Result.direct_run);
```

`direct_run` runs the block at once, `thread_run` on a thread of its own, `skip` drops it (a timer, analytics, networking the target does not need for the result).

Of the system daemons there are those for names (`mDNSResponder`), for the configuration of the network (`configd`), for notifications (`notifyd`, within the process) and for the keychain and certificates (`securityd`). An XPC connection to another one becomes invalid, logged once as `No such service: <name>`, and the target gets the error. Hook the function that asks the daemon if the result needs its answer.

## Capturing values with Frida

Every value a patch returns should come from the device. Ask the device the same question, in the same app:

```bash
frida -U -f com.example.app -l capture.js   # spawn the app with the script
frida -U -n Foo -l capture.js               # or attach to the running app
```

Frida 17 dropped the static `Module.findExportByName(lib, name)`: use `Process.getModuleByName(lib).getExportByName(name)`. The `frida` CLI still provides the `ObjC` bridge.

**The reference sample**: the method's input and output (`args[0]` is `self`, `args[1]` `_cmd`, `args[2]` the first argument):

```js
const method = ObjC.classes.FooSigner["- signWithString:"];
Interceptor.attach(method.implementation, {
  onEnter(args) { this.input = new ObjC.Object(args[2]).toString(); },
  onLeave(ret) { console.log(JSON.stringify({ input: this.input, out: new ObjC.Object(ret).toString() })); }
});
```

**System values** the target reads, from the REPL or a script:

```js
console.log(ObjC.classes.UIDevice.currentDevice().systemVersion().toString());
console.log(ObjC.classes.UIDevice.currentDevice().identifierForVendor().UUIDString().toString());
console.log(ObjC.classes.NSUserDefaults.standardUserDefaults().dictionaryRepresentation().toString());
```

**A file the target opens**: hook `open` with a caller filter, then read the file inside the app:

```js
const open = Process.getModuleByName("libsystem_kernel.dylib").getExportByName("open");
Interceptor.attach(open, {
  onEnter(args) {
    const m = Process.findModuleByAddress(this.returnAddress);
    console.log("open", args[0].readUtf8String(), "from", m === null ? this.returnAddress : m.name);
  }
});
const data = ObjC.classes.NSData.dataWithContentsOfFile_("/path/from/the/log");
console.log(data.base64EncodedStringWithOptions_(0).toString());
```

**A C function or `sysctl`**: `Interceptor.attach` on its export (`sysctlbyname` in `libsystem_c.dylib`), logging the name on enter and the buffer on leave; for an internal function, `Process.getModuleByName("Foo").base.add(offset)`.

**Time and randomness**: if the output changes from run to run, capture what the target reads (`[NSDate date]`, `gettimeofday`, `arc4random`, `SecRandomCopyBytes`) in the same session as the reference sample, and return those values from the harness.
