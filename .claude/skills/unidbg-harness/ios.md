# iOS targets

Read [SKILL.md](SKILL.md) first: the patching loop and its rules apply here.

unidbg emulates arm64 iOS on the system libraries of iOS 7.1.2, among them Foundation, `CFNetwork` and `Security`, with stub `UIKit` and other frameworks, and implements the BSD syscalls and Mach traps itself. The Objective-C runtime (`libobjc` of iOS 15.4) and the Swift libraries are newer, so binaries linked for iOS 13 and later load too, in Swift as well as in Objective-C, with async functions, actors, `Logger`, regular expressions, `Combine`, `CryptoKit` and most of what Foundation has got for Swift since; the rest of the system stays 7.1, and a method or function added since then is there only if a stub provides it. What the cryptographic libraries of 7.1.2 calculate wrong on the device too, such as the wrapping of a key with an own IV, is corrected. An offset to hook inside `libobjc` has to come from the one that is loaded, not from that of 7.1.2. 32-bit iOS is barely usable: the ObjC bootstrap, the hook library and the class dumper exist only for arm64. Use 64-bit.

## Scaffold

```java
package com.example;

import com.github.unidbg.ios.DarwinApp;

public class FooHarness {

    private final DarwinApp app;

    FooHarness() {
        app = DarwinApp.open("unidbg-ios/src/test/resources/com/example/Foo.ipa");
        app.setSystemVersion("16.6");   // of the device the sample is from
        app.setVerbose(true);           // logs file opens and stats, Mach port operations

        // File resolvers and hook listeners go here, before the target is loaded.

        app.load();
        app.run();                      // main(): the stub UIApplicationMain; see below
    }

    String sign(String input) {
        return app.callObjc("FooSigner", "signWithString:", input);
    }

    public static void main(String[] args) {
        FooHarness harness = new FooHarness();
        System.out.println(harness.sign("reference input"));
        harness.app.close();
    }
}
```

In what follows `emulator` is `app.getEmulator()`, `memory` is `emulator.getMemory()`, `module` is what `app.load()` returns, and `objc` is `app.getObjC()`, which is there once the target is loaded. `DarwinApp` is for 64-bit code only.

**What to open:**

- **The IPA**: the app executable with its frameworks, Info.plist, bundle and home directory, and its initializers run as on launch. Take it when the target is in the app executable or needs the app's own frameworks and bundle.
- **One binary**: a dylib, a framework binary or a command-line executable on its own, whose `main` is called by `app.run("arg", ...)`, which gives the exit status. Faster; the target sees no app bundle.

**Hooks before its first code**: what the target does in its `+load` methods and initializers is over when `app.load()` returns. `app.load(executable -> { ... })` runs the code in the braces when the target is mapped and bound, and nothing of it has run yet: hook there what they call. `executable.setInitFunctionListener(...)` tells of each initializer, before it runs and after, and of any other module there or in `memory.addModuleListener(...)`, also when native code calls `dlopen`.

**The defaults**: the root directory is `~/.unidbg/rootfs/<bundle identifier or file name>`, and the environment that of an app. To have it otherwise: `DarwinApp.builder(new File("Foo.ipa")).addEnv("NAME=value").setRootDir(new File("target/rootfs/foo")).addBackendFactory(new HypervisorFactory(true)).open()`.

An IPA:

- The app is found as the first `Payload/<name>.app/` in the IPA. Its files are in a directory of the root directory that has the name of its `CFBundleVersion`; the bundle lives at `/var/containers/Bundle/Application/<UUID>/<name>.app` and the home directory at `/var/mobile/Containers/Data/Application/<UUID>`, with UUIDs derived from the bundle, so they stay the same from run to run.
- `app.run()` runs `main()`. Without a firmware the stub `UIApplicationMain` creates the app delegate, calls `application:didFinishLaunchingWithOptions:` only after `app.getIpa().setCallFinishLaunchingWithOptions(true)`, and returns. Skip `app.run()` when the target does not depend on what launching sets up.
- Device values the stub `UIDevice` reports: `app.getIpa()` has `setModel`, `setName`, `setIdentifierForVendor`, `setAdvertisingIdentifier`, `setCarrierName`, called between `app.load()` and `app.run()`.

One binary:

- If a dylib links `libobjc` or a framework, Foundation, UIKit, CoreFoundation, Security and the other common frameworks are loaded with it. For a plain C or C++ dylib they are not, which is faster: call `((MachOLoader) memory).setObjcRuntime(true)` before loading it if the harness needs classes such as `NSString` all the same.
- The process has the name of the file, or that of `setProcessName`, and the home directory `/var/mobile`.
- Like dyld, the loader keeps one image per install path: a file whose `LC_ID_DYLIB` is that of a loaded library, such as your own copy of CydiaSubstrate or libobjc, gives the loaded one (INFO `... is not loaded from ...`).
- Libraries that the target needs besides those of the system are looked for where its run paths (`@rpath`, `@loader_path`, `@executable_path`) say, so keep the folders as they are in the app. One that is not found is an INFO line (`load dependency ... failed`), and WARN `The initializers of ... are not called` names the symbols that are missing for it: supply the library, or a `HookListener` for the symbols.

**The iOS version** is 7.1.2 unless `app.setSystemVersion` sets the device's, before the target is loaded, since initializers ask too. `UIDevice`, `NSProcessInfo`, `SystemVersion.plist`, `sysctlbyname("kern.osproductversion")` and `@available` / `#available` all answer with it, and what newer systems do differently is done from that version on, such as the `description` of `NSData`. The libraries stay those of iOS 7.1, except for `libobjc` (iOS 15.4), `libc++` (LLVM 23), `zlib` (1.2.12), `sqlite` (3.54.0), and what was added of the C functions that came until iOS 18, such as `clock_gettime`, `openat`, `os_sync_wait_on_address` and `dispatch_block_create`, and of CoreFoundation, Foundation and Security: a target that is told a newer version takes the way that may call what they do not have.

**The libraries of a real iOS 7 to 27** take the place of those of iOS 7.1.2 and of the stubs when the harness names a firmware: the real `UIKit`, `CoreTelephony`, `CoreLocation`, `LocalAuthentication`, TLS and Foundation of that system. Choose them when a target needs what the stubs do not have, or wants the behavior of a system that is not that old: iOS 12.5.8, the last system of the iPhone 5s, unless the target wants another, such as iOS 13.7 of the iPhone SE for scenes, `BGTaskScheduler`, SwiftUI or a minimum version of 13, iOS 14.8 for `UTType` or a minimum version of 14, iOS 15.8.8 for `async` functions of Swift or a minimum version of 15, iOS 16.7.16 of the iPhone 8 for a minimum version of 16, and iOS 17.7, 18.7.13, 26.6.2 or 27.3.1 for a minimum version of 17, 18, 26 or 27. The libraries of these four are for arm64e: a target for arm64 runs with them as on such a device. They belong to Apple, so they are not in the repository: the first run takes the files that it needs out of the firmware on the server of Apple, shows on the console how far that is, and keeps them in `~/.unidbg/firmware` for all harnesses.

| `Firmware` | downloaded | kept |
|---|---|---|
| `IOS_27_3_1` | 3.3 GB | 8.6 GB |
| `IOS_26_6_2` | 2.8 GB | 7.3 GB |
| `IOS_18_7_13` | 2.4 GB | 6.2 GB |
| `IOS_17_7` | 2.4 GB, half of which takes 3.4 GB on the disk until it is unpacked | 5.3 GB |
| `IOS_16_7_16` | 2.1 GB, half of which takes 3.7 GB on the disk until it is unpacked | 4.4 GB |
| `IOS_15_8_8` | 1.8 GB | 3.7 GB |
| `IOS_14_8` | 1.6 GB | 3.6 GB |
| `IOS_13_7` | 1.3 GB | 2.9 GB |
| `IOS_12_5_8` | 1.0 GB | 2.2 GB |
| `IOS_11_4_1` | 0.9 GB | 1.9 GB |
| `IOS_10_3_3` | 2.4 GB, which take 4.8 GB on the disk until they are unpacked | 1.4 GB |
| `IOS_9_3_5` | 1.3 GB, which stay on the disk until they are unpacked | 1.3 GB |
| `IOS_8_4_1` | 1.3 GB, which stay on the disk until they are unpacked | 1.2 GB |
| `IOS_7_1_2` | 0.4 GB | 1.0 GB |

```java
DarwinApp app = DarwinApp.builder(new File("Foo.ipa")).setFirmware(Firmware.IOS_12_5_8).open();
DarwinSyscallHandler handler = (DarwinSyscallHandler) app.getEmulator().getSyscallHandler();
handler.getTelephony().setCarrierName("...");   // the SIM and its network
handler.getIdentifiers().setIdentifierForVendor(UUID.fromString("..."));   // and setAdvertisingIdentifier
```

- `setFirmware(new File("iPhone_4.0_64bit_12.5.8_16H88_Restore.ipsw"))` takes an IPSW that is there already, and also a directory with its files, for a host without a network. That of iOS 7, 8 or 9 is encrypted: take the ZIP file of the update for it, whose address is in `Firmware`. Only the systems in the enum `Firmware`, which unidbg was tested with, can be set. An interrupted download goes on with the next run.
- The system says that it is the version of the firmware, so leave out `setSystemVersion`. The device is still the iPhone 5s of the registry below, whose two files can be replaced here too.
- A binary whose minimum version is newer than the firmware may not run: relative method lists, constant arrays and dictionaries, and functions added since are not there. A WARN tells of it when it is loaded. Take the libraries of 7.1.2 for it.
- `app.run()` of an app launches it with the real `UIApplicationMain`, and returns 0 once the app is active and its main thread waits: the delegate got `application:didFinishLaunchingWithOptions:` and `applicationDidBecomeActive:`, and the window has its views. Nothing is shown. Calls run on the main thread, and what the app put off meanwhile, such as timers, blocks for the main queue and answers of the network, runs in `app.getEmulator().getThreadDispatcher().runThreads(2, TimeUnit.SECONDS)`. Launching takes some seconds, so skip `app.run()` when the target does not depend on it.
- `os_log` and `Logger` show their messages only with `addEnv("OS_ACTIVITY_DT_MODE=enable")`, `NSLog` always.
- An offset to hook inside a system library is that of the shared cache.
- Each emulator takes 0.1 GB of memory more with iOS 12, and 0.4 GB with iOS 18. The files of the system are mapped, so do not delete them while it runs. The values of the stubs, such as `app.getIpa().setModel`, are not for them: `app.run()` throws when one is set.

**An app or a program of macOS** can have the libraries of the Mac that the harness runs on, for which nothing is downloaded: Apple silicon, macOS 26 or later, any backend. An app gets them by itself where they are, a program or a dylib after `setHostSystem()`:

```java
DarwinApp app = DarwinApp.builder(new File("/Applications/Foo.app"))   // the directory: its executable is loaded. Foo.dmg works too
        .addBackendFactory(new HypervisorFactory(false)).open();
DarwinApp tool = DarwinApp.builder(new File("foo"))                    // a program or a dylib
        .setHostSystem().addBackendFactory(new HypervisorFactory(false)).open();
```

- `app.run("-v", "a.txt")` in place of `app.load()` lets the initializers see the arguments too: Swift and `NSProcessInfo` keep those that were there at first.
- The guest sees the files of the system and those of the app, read from the Mac, and besides them only what is in the root directory. It writes only there. Give it a file with `app.addIOResolver`.
- The home directory is `/var/mobile`. An app of the App Store is in a sandbox, by its entitlement `com.apple.security.app-sandbox`, and has `/var/mobile/Library/Containers/<bundle identifier>/Data` in its place.
- **Anywhere else**, and after `setHostSystem(false)`, it has the libraries of iOS: those of unidbg, or of `setFirmware`. An app is in `/Applications/Foo.app` for the guest then. AppKit is a stub, and what only macOS has is missing, which the log tells as `load dependency ... failed`. An app that is made for macOS 13 or later needs the firmware of iOS 16 or later, or the libraries of unidbg. Choose this at once when the harness is to end up on a server.
- An app in a `.dmg` is unpacked to `~/.unidbg/apps` once. It has to be the only one at the top of the image.
- An offset to hook inside a system library is the one that `dyld_info -disassemble` shows on the Mac, less the address of the library. It changes with each update of macOS.
- There is no window server, so `NSApplicationMain` does not get to an app that runs: call what the target is made of. A key of `SecKeyCreateRandomKey` needs `kSecUseDataProtectionKeychain`.

`DarwinApp` only puts together what can be used by itself as well: `IpaLoader64` with an `EmulatorConfigurator`, `DarwinEmulatorBuilder` with `memory.setLibraryResolver(new DarwinResolver())`, `emulator.loadLibrary(file)`, `BundleLoader` for a `.framework` directory. An older harness that does it step by step needs no change but to drop `setEnableThreadDispatcher(true)`, which is gone. With `DarwinApp` the `exit` of the target ends the call that is running, and its `abort` fails it; with the older ones `exit` ends the process of Java and `abort` opens the debugger.

## Call

```java
// a class method, or the method of an object, by the types that it is declared with
String out = app.callObjc("FooSigner", "signWithString:", "input");
ObjcObject signer = app.callObjc("FooSigner", "signerWithKey:", "k");         // or "sharedInstance"
byte[] raw = signer.invoke("signData:options:", data, 1);
long count = signer.invoke("count");

// a function: without the "_" that its symbol begins with, or by its offset from the first byte of the image
CallResult ret = app.call("foo_encrypt", "input", 5);
byte[] buffer = new byte[32];
int length = app.call(0x1f9ca8, data, data.length, buffer).intValue();
```

- Arguments of a method: a `String` is an `NSString`, a selector or a C string and a `byte[]` an `NSData` or a buffer, as the method declares it. Numbers and `BOOL` are converted. Any other object is an `ObjcObject`, `null` is `nil`.
- The result of a method: an `NSString` or a C string is a `String`, an `NSData` a `byte[]`, any other object an `ObjcObject`, and a number that of its type: `Boolean` for `BOOL`, `Float`, `Double`, `Integer` up to 32 bits, `Long` for `NSInteger`, `NSUInteger` and `unsigned int`. A method that takes or returns a structure, such as a `CGRect`, throws.
- Arguments of a function: numbers with the type they have in C, a `String` as a C string, a `byte[]` as a buffer that has afterwards what the function stored to it, a pointer, `null`. For an `NSString` give `objc.newString(input)`, for an `NSData` `objc.newData(bytes)`. The result is asked for by its type: `intValue()`, `longValue()`, `doubleValue()`, `getPointer()`, `getString()` for a C string, `getBytes(length)`; an object is `ObjcObject.create(emulator, ret.getPointer())`.
- **A failed run throws at the call**, an `IllegalStateException` with the reason as its cause. An uncaught exception of the target is one that calls `abort()`: the line `*** Terminating app due to uncaught exception` in front of it has its name and reason. The older calls, `callObjc`, `callObjcInt` and `callObjcLong` of an `ObjcObject`, `module.callFunction` and `symbol.call`, only log a WARN and return -1 or an object at that address; `emulator.getFailure()` then has the exception.
- What `invoke` cannot call, because the class does not declare the method and forwards it, `signer.callObjc("name:", ...)` can: it gives the arguments as they are, so wrap a `String` with `objc.newString`, and the result is an `ObjcObject` with `toNSString()` and `toNSData()`.
- There is no `NSDictionary` wrapper: build one with `ObjcObject dictionary = app.callObjc("NSMutableDictionary", "dictionary")` and `dictionary.invoke("setObject:forKey:", "value", "key")`, read it with `dictionary.invoke("objectForKey:", "key")`.
- A block argument, such as a completion handler, is a `NSBlock` that Java implements: `objc.newBlock((emu, args) -> { ObjcObject data = ObjcObject.create(emu, args.getPointerArg(1)); ...; return 0; })`. Argument 0 is the block itself, its own start at 1. The block may be called after the method returned, on another thread of the guest.
- **Variadic functions and methods** (`stringWithFormat:`, `NSLog`, `printf`) cannot be called from the harness: on arm64 Apple platforms variadic arguments go on the stack, and the harness passes them in registers. `[NSString stringWithFormat:@"%@-%@", a, b]` called this way gives `(null)-(null)`.
- `objc.getClass("FooSigner")` gives the class and throws when it is missing, `objc.lookUpClass` returns `null`.
- Selectors and ivars of a class: `ClassDumper.getInstance(emulator).dumpClass("FooSigner")` prints its definition.

**What the target logs** goes to the standard error, `System.err` of the harness, and often says why it gives up: `NSLog`, `syslog`, and `os_log` or `Logger` in the form of `log stream --style compact`, with the private values readable:

```
2026-12-27 14:54:17.927 E  Foo[4711:2fbf] [com.example.foo:signer] cannot read /private/var/foo: No such file or directory
```

The two letters are the type: `Df` default, `I` info, `E` error, `F` fault. Messages of the type debug, `Db`, come with `addEnv("OS_ACTIVITY_MODE=debug")` on the builder; `OS_ACTIVITY_MODE=disable` turns the log of `os_log` off.

## The environment

### ObjC methods

The target asks the system or the app through ObjC: `UIDevice`, `NSBundle`, `NSUserDefaults`, `NSProcessInfo`, its own classes. Trace every message the emulated code sends, with the caller (the ObjC counterpart of Android's verbose JNI log):

```java
HookLoader.load(emulator).hookObjcMsgSend((emu, systemClass, className, cmd, lr) -> {
    System.out.printf("[%s %s] from %s%n", className, cmd, lr); // className can be null
    return false; // false: send it; true: skip it, which gives nil or 0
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
app.addIOResolver((emu, path, oflags) -> {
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
- For a program that runs outside of a sandbox override `isSandboxed` to return `false`: then there are no protected keys, `sandbox_check` allows everything, and `fork` and `vfork` make a real child, which runs in turn with its parent and has memory, descriptors, signal handlers and Mach ports of its own. `waitpid`, `kill` and `SIGCHLD` work between them. Only the first process returns to Java: a child that leaves the function that Java has called ends, with a WARN.

`csops` and `xpc_copy_entitlement_for_self` tell of the same entitlements.

### C functions

```java
ISubstrate substrate = Substrate.getInstance(emulator);
substrate.hookFunction(module.findSymbolByName("_SecItemCopyMatching"), new ReplaceCallback() { ... });  // inline, every caller

IFishHook fishHook = FishHook.getInstance(emulator);
fishHook.rebindSymbolImage(module, "_sysctlbyname", new ReplaceCallback() { ... });   // only the calls of one image
```

### Files

`app.setVerbose(true)` prints opens and stats:

```
File opened '/etc/master.passwd' with oflags=0x0 from RX@0x100481230[libsystem_kernel.dylib]0x19230
File stat '/Library/Managed Preferences' errno is 2 from RX@0x1009ee488[CoreFoundation]0x46488
```

An `IOResolver<DarwinFileIO>`, given to `app.addIOResolver` before the target is loaded, answers them; it works as on Android (see [android.md](android.md), "Files"), with the classes of `com.github.unidbg.ios.file`: `ByteArrayFileIO(oflags, path, bytes)`, `SimpleFileIO(oflags, file, path)`, `DirectoryFileIO(oflags, path, dir)`. Files placed under the root directory at the same path are served too.

- **`NSUserDefaults`** of the app: `app.addIOResolver(new NSUserDefaultsResolver(bundleIdentifier, map))` serves `Library/Preferences/<bundle id>.plist` from a `Map<String, Object>` (dump the device's with Frida, below).
- **The iOS version** follows `setSystemVersion` (see above), and with it go the number of the build (`SystemVersion.plist`, `kern.osversion`), the release of the kernel (`kern.osrelease`, `uname`) and the version of `CFNetwork`, so the User-Agent of `NSURLSession` (and the form of `Accept-Language`, which is another one since iOS 15): they are in `unidbg-ios/src/main/resources/ios/releases.txt`. Override `getBuildVersion` of the syscall handler for another build of the same version, and `getKernelVersion` when the target reads `kern.version`: its date and the number of xnu stay those of 7.1.2. `Foundation` goes by the version as well: `[NSURL URLWithString:@"https://a.b/c d"]` is nil below 17.0, and `https://a.b/c%20d` from there on if the target was built with the SDK of iOS 17, which its load commands tell.
- **Language and region** are those of Java: `Locale.getDefault()` gives `AppleLanguages` ("zh-Hans-CN"; "zh-Hans" before iOS 9) and `AppleLocale` ("zh_CN"), and with them `Accept-Language` of requests, the localization that the bundle of an app takes, the texts of errors (`localizedDescription`) and all formats. Call `Locale.setDefault(Locale.SIMPLIFIED_CHINESE)` before the emulator is made to have what a device in China sends. The frameworks have English and Chinese texts only, and use Chinese ones, as on a device, only for an app that has a Chinese localization itself: a library in a harness gets English.
- **The keychain** is the file `private/var/Keychains/keychain-2.plist` under the root directory, one array of items for each class with the attributes by the names that `Security` has for them (`acct`, `svce`, `agrp`, `v_Data`). It stays from run to run, and is read when the target first asks for an item: let it save one, and edit the file to give it the items of the device. A process sees the items of its access groups only, those of `keychain-access-groups` and `application-identifier` in its entitlements; without entitlements the group is `unidbg`. The user, whom `LAContext` asks as well, agrees to everything, so that an item with an access control is found at once. A key of the Secure Enclave is there too, and is as little exported as on a device.

### Syscalls and Mach traps

A syscall unidbg does not implement fails with `ENOSYS`, and a Mach trap with `KERN_INVALID_ARGUMENT`, and the target goes on. A WARN has its name and number, what the target gave it, and in `LR` the code that made it:

```
WARN [com.github.unidbg.unix.UnixSyscallHandler] - The system call <name> is not implemented and fails with ENOSYS: NR=<n>, arguments=[...], LR=...
WARN [com.github.unidbg.ios.DarwinSyscallHandler] - The trap <name> is not implemented and fails with KERN_INVALID_ARGUMENT: NR=-<n>, LR=...
```

`NR` comes from `x16`: a positive one is a BSD syscall, a negative one a Mach trap (`-31` is `mach_msg_trap`); the names are in `unidbg-ios/src/main/resources/ios/syscalls.txt`. Other WARNs of this kind: a call that is for the whole system, such as `mount` or `reboot`, "fails with EPERM, as for an app", one that would start another program (`posix_spawn`, `execve`) or process (`fork`) fails as in the sandbox, and one that is given an address without memory "fails with EFAULT", which some libraries do on purpose to find out what is mapped. A WARN `handleInterrupt ...` has the exception that a call or one of unidbg's own trampolines threw: read what follows it. An unknown `sysctl` is an INFO `sysctl number=[...], ..., name=...` and fails with `ENOENT`, as on a device: the 240 of iOS 7.1.2 on an iPhone 5s are in `unidbg-ios/src/main/resources/ios/sysctls.txt`; an unknown Mach message is a WARN `mach_msg_trap header=...`.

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

Give it to the builder, which calls the constructor before anything of the harness is there:

```java
DarwinApp app = DarwinApp.builder(new File("Foo.ipa")).setSyscallHandler(FooSyscallHandler::new).open();
```

### The network

TCP and UDP sockets of the target are real ones of the host: what it sends leaves the machine, and an answer has to come from the peer. That goes for `NSURLConnection` and `NSURLSession` as well, which make their requests as on iOS 7.1.2: HTTP/1.1, TLS up to 1.2, no App Transport Security. The delegate of a connection of the main thread needs a run loop that runs. To keep a connection from being made, answer `connect` (98, and 409 for `connect$NOCANCEL`) and `connectx` (447) with `-UnixEmulator.ECONNREFUSED`.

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

The threads that the target starts and the blocks that it sends to a global queue run while the function that is called waits, as for a semaphore, or in turns with it once it has run for 100 ms, and go on with the next call. `dispatch_sync` waits for what is on the queue before it, but runs its block at once when the queue is the main one. To drop a block that the result does not need, a timer or analytics, hook the function of the target that sends it.

Of the system daemons there are those for names (`mDNSResponder`), for the configuration of the network (`configd`), for notifications (`notifyd`, within the process) and for the keychain and certificates (`securityd`), and those that the libraries of a firmware ask besides, for telephony, the types of files, the location, Touch ID and the like. An XPC connection to another one becomes invalid, logged once as `No such service: <name>`, and the target gets the error. Hook the function that asks the daemon if the result needs its answer.

## The same script of Frida on the device and here

What a script of Frida prints on the device can be compared with what it prints here, method by method. It runs in the emulated process, and has `ObjC` as with the `frida` tool:

```java
app.loadFrida(new File("trace.js"));   // before load(), so that hooks in Process.attachModuleObserver come before the initializers
app.load();
```

```js
Process.attachModuleObserver({
  onAdded(module) {
    if (module.name === "Foo") {
      Interceptor.attach(ObjC.classes.FooSigner["- signWithString:"].implementation, { onEnter(args) { console.log(new ObjC.Object(args[2])); } });
      Interceptor.attach(module.base.add(0x1234), { onLeave(ret) { console.log(ret); } });
    }
  }
});
```

Log arguments and results on both sides, and follow the first difference. `app.listenFrida(27042)` waits for a tool instead, as `frida -H 127.0.0.1:27042 -f re.frida.Gadget -l trace.js` or `frida-trace`: call it after `app.load()` when the script uses the classes of the target at once. `app.serveFrida()` has the process answer the tool between the calls. The latest Frida is downloaded; `app.setFridaVersion("16.7.19")` takes the one that the device runs, for a script that depends on it. A program of macOS takes a script the same way. For a trace of the instructions `emulator.traceCode` and `traceKtr` are faster than `Stalker`.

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
