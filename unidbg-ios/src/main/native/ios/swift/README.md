# The Swift libraries of 64-bit iOS

iOS 7.1.2, whose libraries unidbg has, knows nothing of Swift. What a target needs of it is in
`src/main/resources/ios/override/usr/lib/swift`, and in `override/System/Library/Frameworks` for the two frameworks that are all in
Swift, `Combine` and `CryptoKit`. Most of it is built here out of open sources, and what has none is a binary that Apple made. This
file says of each where it is from and what was changed.

## Building

    ./build.sh [folder]

on a Mac, with cmake and ninja and with the Xcode whose compiler has the version that the script names: Xcode 27.3 (27C47), Apple
Swift 6.4.4, iPhoneOS 27.3 SDK. The sources are cloned into the folder, which is a new temporary one without the argument, and are
left alone there when they exist. The script does everything that is described here, there are no other steps.

    ./exports.py [library]

compares the result with the lists of symbols of the SDK (`*.tbd`): it counts what each library misses, or lists it for the one that it
is given, such as `libswiftDispatch` or `CryptoKit`.

## Sources

All of them are under the Apache License 2.0, with the Runtime Library Exception but for `swift-crypto`. That one has a copy of BoringSSL
inside, under the same license, and one of XKCP, which is in the public domain (CC0).

| Folder | Repository | Tag | Commit |
| --- | --- | --- | --- |
| `swift` | https://github.com/swiftlang/swift | `swift-6.4.4-RELEASE` | `92e53ed5986fdf5c873876b5fb2ea6e0e4143eda` |
| `swift-5.4.3` | https://github.com/swiftlang/swift | `swift-5.4.3-RELEASE` | `282fe25d1757ff9974ade028d92111acdae6876a` |
| `swift-5.2.5` | https://github.com/swiftlang/swift | `swift-5.2.5-RELEASE` | `71d85a7c28eed8f46241649a723ddf23989139c6` |
| `regex/swift-experimental-string-processing` | https://github.com/swiftlang/swift-experimental-string-processing | `swift-6.4.4-RELEASE` | `1aff0639198e4dd7845c16d24f9700f77b975609` |
| `swift-foundation` | https://github.com/swiftlang/swift-foundation | `swift-6.4.4-RELEASE` | `3b2296d9ed86ccc4e653fe8190de568d75c94b47` |
| `swift-system` | https://github.com/apple/swift-system | `1.9.1` | `97add3185a407c9c2a8b5a09578c49bda2706dba` |
| `swift-crypto` | https://github.com/apple/swift-crypto | `5.4.0` | `df01f95c89b1e93435419ed15ffd51c9d98293db` |

The overlays, which are what a framework has for Swift, left the repository of Swift step by step: 5.2.5 is the last release with those of
most frameworks, 5.4.3 the last one with CoreFoundation, CoreGraphics, Dispatch and ObjectiveC. Apple went on with them in the frameworks
themselves, without sources, so what later systems added to them is only here where a `Newer.swift` has it.

| Libraries (`libswift….dylib`) | Built from |
| --- | --- |
| `Core`, `_Concurrency`, `SwiftOnoneSupport` | `swift/Runtimes/Core` |
| `_RegexParser`, `_StringProcessing`, `RegexBuilder` | `swift/Runtimes/Supplemental/StringProcessing` with the sources of `swift-experimental-string-processing` |
| `Observation`, `Synchronization`, `Distributed`, `_Volatile` | `swift/Runtimes/Supplemental` |
| `Darwin` | `swift-5.4.3/stdlib/public/Platform` |
| `_Builtin_float`, `_DarwinFoundation1`…`3`, `_errno`, `_math`, `_signal`, `_stdio`, `_time`, `sys_time`, `unistd` | nothing: newer systems have parts of `Darwin` in them, here they pass on all of it |
| `CoreFoundation`, `CoreGraphics`, `Dispatch`, `ObjectiveC` | `swift-5.4.3/stdlib/public/Darwin` |
| `Accelerate`, `ARKit`, `AssetsLibrary`, `AVFoundation`, `CallKit`, `CloudKit`, `Compression`, `Contacts`, `CoreAudio`, `CoreData`, `CoreImage`, `CoreLocation`, `CoreMedia`, `GameplayKit`, `GLKit`, `HomeKit`, `Intents`, `MapKit`, `MediaPlayer`, `Metal`, `MetalKit`, `ModelIO`, `NaturalLanguage`, `Photos`, `QuartzCore`, `SceneKit`, `simd`, `SpriteKit`, `UIKit`, `Vision`, `XPC` | `swift-5.2.5/stdlib/public/Darwin` |
| `os` | the same, but its `OSLog*.swift` from `swift/stdlib/private/OSLog`, which has `Logger` and the messages of today's compiler |
| `System` | `swift-system/Sources/System` |
| `Foundation_additions` | `Foundation` here, with `Locale+Components.swift`, `Locale+Language.swift` and `Locale+Components_ICU.swift` of `swift-foundation` |
| `CryptoKit.framework` | `swift-crypto/Sources`: `Crypto` with `CryptoBoringWrapper`, `CCryptoBoringSSL`, `CXKCP` and `CXKCPShims`, and `CryptoKit` here |

## Changes to the sources

`build.sh` copies the sources of the overlays and applies `patches/*.patch` to the copies.

| Patch | What and why |
| --- | --- |
| `CloudKit` | Leaves out names of `CKContainer.Application`, and the script two files with those of `CKRecord.Reference` and `CKShare.Participant`: the SDK names these types so by itself now. |
| `Compression` | Adds the algorithms `brotli` and `lzbitmap` of newer systems. |
| `CoreGraphics` | Calls the C functions where the overlay used names that the SDK no longer gives them for Swift. Leaves out four functions of `Private.swift` that only told of new names: the overlay itself was compiled into calls of them, which end the program. |
| `CryptoKit` | Makes the errors those of the CryptoKit of macOS 27, as sampled: the original passes on the codes of BoringSSL, where a target may look for `authenticationFailure`. Reads the bytes of a nonce in place, as the SDK has it. |
| `Darwin` | `environ` is read by `_NSGetEnviron()`, as the function of the library of Swift that it called is gone. `POSIXErrorCode` knows `EOPNOTSUPP`, 102, as newer systems do. |
| `Dispatch` | Adds the initializer of `DispatchWorkItem` that takes a block, which today's compiler uses for `DispatchWorkItem { }`, and the functions in C that `asyncAndWait` needs; declares `swift_reportError`, whose header is not among the sources; opens a function to `Newer.swift`. |
| `Foundation` | Leaves out the settings of the user and the systems of numbers of a locale, which need the rest of `swift-foundation`; asks ICU for the parent of a language, since `ualoc_getAppleParent()` is missing in that of iOS 7.1. |
| `os` | As for `Dispatch`: `swift_reportError` and a function for `Newer.swift`. |
| `System` | Two internal functions throw, as they do in the SDK. They are inlined into targets, so the names of their symbols matter. |
| `XPC` | Leaves out `XPC_TYPE_ACTIVITY`, which iOS does not have, and renames a module in C whose name the SDK has as well. |

The script itself makes three changes that a patch would only blow up:

- `CGFloat` moves from `CoreGraphics` to `CoreFoundation`, where it is since iOS 16. `@_originallyDefinedIn` keeps the names of its symbols.
  `libswiftCoreGraphics` passes on what `libswiftCoreFoundation` has, for targets of either age.
- `swift-crypto` passes on the `CryptoKit` of the system on a platform of Apple, and calls itself `Crypto`. Both are changed throughout, and
  nothing that uses BoringSSL is `@inlinable`, as the compiler does not allow it for a library that may change.
- `Foundation/newer.pl` turns the sources of `swift-foundation`, which are of Foundation itself, into sources of a module next to it.

The versions in `@available` and `@_originallyDefinedIn` are iOS 8.0 throughout: with a later one the compiler emits a symbol `$ld$…` for each
symbol and each system between, which makes the library four times as large. It cannot be linked for an iOS older than 15.0 either, as those had their
Swift libraries inside of the app.

## Written here

- `Newer.swift` in `Darwin`, `Dispatch`, `ModelIO`, `os` and `QuartzCore`: what newer systems added to these overlays.
- `Darwin/force_load.c`, `overlay_shims.modulemap`: parts of the build.
- `Foundation/URL.swift`, `Foundation/Locale.swift`, `Foundation/Newer.swift`: what newer systems added to Foundation for Swift, such as
  `URL(filePath:)`, `appending(path:)`, `Locale.Components` and `Locale.language`. They behave as macOS 27 did in samples.
- `CryptoKit/SecureEnclave.swift.gyb`: the keys of the Secure Enclave, which `swift-crypto` does not have. They are ordinary ones, and the
  data to store a key with is the key itself.
- `Foundation/numbering.cpp`, `Foundation/shims`: the functions `unumsys_*` of ICU over the classes that the ICU of iOS 7.1 has.

The members are added to a library of their own, `libswiftFoundation_additions.dylib`, because `libswiftFoundation.dylib` is a binary. They
have the symbols of Foundation since the module says so with `@_originallyDefinedIn`. `MachOLoader.ADDITIONS` ties the two together, just as
it does for the libraries in C.

`Calendar.Identifier` has got its `Codable` from the type `_CodedCalendarIdentifier` here, whose conformances the linker gives a second name. The
compiler drops one that is declared for a type for which the SDK declares it too.

`FoundationNewer::` in front of a name in these sources is the module selector of Swift 6.4: the SDK has a type of the same name.

## Binaries of Apple

These have no sources. They are the most recent ones that are still libraries of their own and are not cut down to stubs.

| Libraries | From |
| --- | --- |
| `Foundation`, `CoreML`, `CoreNFC`, `DataDetection`, `FileProvider` | the simulator of iOS 15.5; later systems have the first one inside of Foundation.framework |
| `MetricKit`, `Network`, `UniformTypeIdentifiers` | the simulator of iOS 15.4. The overlay of Network in `swift-5.2.5` builds too, but has a third of the symbols |
| `Combine.framework` | the simulator of iOS 15.4 |
| `PhotosUI` | the simulator of watchOS 10 |
| `AppleArchive`, `WebKit` | the simulator of iOS 18.2 |

Their code for arm64 is that of a device but for the platform in the header, which unidbg does not look at.

`Combine` has all of the public functions of iOS 27, and did the same as that of macOS 27 in about a hundred samples. OpenCombine
(https://github.com/OpenCombine/OpenCombine, tag `0.14.0`) can be built as `Combine` too, but it lacks `merge`, `combineLatest` and
`collect(.byTime)`, which would have to be written here.

## How a target finds them

An app that is linked for iOS 15 takes `libswiftCoreFoundation.dylib` and the like by name. One for a later system expects the symbols in the frameworks,
as in CoreFoundation.framework for `CGFloat`: the lists of the SDK name the libraries under `$ld$previous`. `MachOLoader.findSwiftLibraries`
therefore loads the library of a framework next to it and searches it as if the framework had these symbols.
