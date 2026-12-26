import Combine
import CryptoKit
import Foundation

// CryptoKit and Combine, the frameworks that are all in Swift. The vectors are those of the standards, the errors those of the CryptoKit of a Mac.

private func bytes(_ hex: String) -> Data {
  let digits = Array(hex.utf8).map { $0 > 57 ? $0 - 87 : $0 - 48 }
  return Data(stride(from: 0, to: digits.count, by: 2).map { digits[$0] << 4 | digits[$0 + 1] })
}

private func bytes(_ key: SymmetricKey) -> Data {
  key.withUnsafeBytes { Data($0) }
}

private func expect<T: Equatable>(_ error: T, line: Int32 = #line, from body: () throws -> Any) throws where T: Error {
  do {
    _ = try body()
  } catch let thrown as T {
    return try expect(thrown == error, line: line)
  }
  throw Failure(line: line)
}

/** An error for which CryptoKit has no comparison. */
private func expectCore(_ code: Int32, line: Int32 = #line, from body: () throws -> Any) throws {
  do {
    _ = try body()
  } catch CryptoKitError.underlyingCoreCryptoError(let error) {
    return try expect(error == code, line: line)
  }
  throw Failure(line: line)
}

private func expect(_ error: CryptoKitError, line: Int32 = #line, from body: () throws -> Any) throws {
  do {
    _ = try body()
  } catch let thrown as CryptoKitError {
    return try expect("\(thrown)" == "\(error)", line: line)
  }
  throw Failure(line: line)
}

private let text = Data("The quick brown fox jumps over the lazy dog".utf8)

@_cdecl("newer_digests")
public func digests() -> Int32 {
  run {
    try expect(SHA256.hash(data: text) == bytes("d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"))
    try expect(SHA384.hash(data: text) == bytes("ca737f1014a48f4c0b6dd43cb177b0afd9e5169367544c494011e3317dbf9a509cb1e5dc1e85a941bbee3d7f2afbc9b1"))
    try expect(SHA512.hash(data: text)
      == bytes("07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6"))
    try expect("\(Insecure.MD5.hash(data: text))" == "MD5 digest: 9e107d9d372bb6826bd81d3542a419d6")
    try expect(Insecure.SHA1.hash(data: text) == bytes("2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"))
    var hash = SHA256()
    hash.update(data: text.prefix(20))
    let copy = hash
    hash.update(data: text.dropFirst(20))
    try expect(hash.finalize() == SHA256.hash(data: text) && copy.finalize() == SHA256.hash(data: text.prefix(20)))
    if #available(iOS 26.0, macOS 26.0, *) {
      try expect(SHA3_256.hash(data: text) == bytes("69070dda01975c8c120c3aada1b282394e7f032fa9cf32f4cb2259a0897dfc04"))
    }

    let key = SymmetricKey(data: Data("Jefe".utf8)), message = Data("what do ya want for nothing?".utf8)
    let code = HMAC<SHA256>.authenticationCode(for: message, using: key)
    try expect(Data(code) == bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"))
    try expect(HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: message, using: key))
    try expect(!HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: text, using: key))

    let material = SymmetricKey(data: Data(repeating: 0x0b, count: 22))
    let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: material, salt: bytes("000102030405060708090a0b0c"), info: bytes("f0f1f2f3f4f5f6f7f8f9"), outputByteCount: 42)
    try expect(bytes(derived) == bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"))
  }
}

@_cdecl("newer_ciphers")
public func ciphers() -> Int32 {
  run {
    let key = SymmetricKey(data: bytes("feffe9928665731c6d6a8f9467308308")), other = SymmetricKey(size: .bits128)
    let plain = bytes("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
    let box = try AES.GCM.seal(plain, using: key, nonce: .init(data: bytes("cafebabefacedbaddecaf888")))
    try expect(box.tag == bytes("4d5c2af327cd64a62cf35abd2ba6fab4"))
    try expect(box.ciphertext
      == bytes("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"))
    try expect(try AES.GCM.open(.init(combined: box.combined!), using: key) == plain)
    try expect(.authenticationFailure) { try AES.GCM.open(box, using: other) }
    try expect(.authenticationFailure) { try AES.GCM.open(box, using: key, authenticating: text) }
    try expect(.incorrectKeySize) { try AES.GCM.seal(plain, using: SymmetricKey(data: text)) }
    try expect(.incorrectParameterSize) { try AES.GCM.SealedBox(combined: Data(count: 27)) }

    let letter = Data("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
    let long = SymmetricKey(data: Data(0x80...0x9f)), more = bytes("50515253c0c1c2c3c4c5c6c7")
    let sealed = try ChaChaPoly.seal(letter, using: long, nonce: .init(data: bytes("070000004041424344454647")), authenticating: more)
    try expect(sealed.tag == bytes("1ae10b594f09e26a7e902ecbd0600691") && sealed.ciphertext.prefix(4) == bytes("d31a8d34"))
    try expect(try ChaChaPoly.open(.init(combined: sealed.combined), using: long, authenticating: more) == letter)
    try expect(.authenticationFailure) { try ChaChaPoly.open(sealed, using: long) }
    try expect(.incorrectKeySize) { try ChaChaPoly.seal(letter, using: key) }

    let wrapping = SymmetricKey(data: Data(0...15)), wrapped = SymmetricKey(data: bytes("00112233445566778899aabbccddeeff"))
    let result = try AES.KeyWrap.wrap(wrapped, using: wrapping)
    try expect(result == bytes("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"))
    try expect(try AES.KeyWrap.unwrap(result, using: wrapping) == wrapped)
    try expect(.unwrapFailure) { try AES.KeyWrap.unwrap(result, using: other) }
    try expect(.wrapFailure) { try AES.KeyWrap.wrap(SymmetricKey(data: Data(count: 3)), using: wrapping) }
  }
}

@_cdecl("newer_curves")
public func curves() -> Int32 {
  run {
    let alice = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    let bob = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
    try expect(alice.publicKey.rawRepresentation == bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
    let secret = try alice.sharedSecretFromKeyAgreement(with: bob)
    try expect(secret == bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))

    let edwards = try Curve25519.Signing.PrivateKey(rawRepresentation: bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    let known = bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    try expect(edwards.publicKey.rawRepresentation == bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
    try expect(edwards.publicKey.isValidSignature(known, for: Data()) && !edwards.publicKey.isValidSignature(known, for: text))
    try expect(edwards.publicKey.isValidSignature(edwards.signature(for: text), for: text))

    let key = try P256.Signing.PrivateKey(rawRepresentation: bytes("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"))
    let x = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    try expect(key.publicKey.rawRepresentation == bytes(x + "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"))
    let signature = try P256.Signing.ECDSASignature(rawRepresentation:
      bytes("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"))
    try expect(key.publicKey.isValidSignature(signature, for: Data("sample".utf8)) && !key.publicKey.isValidSignature(signature, for: text))
    try expect(key.publicKey.isValidSignature(key.signature(for: SHA256.hash(data: text)), for: text))
    try expect(try P256.Signing.ECDSASignature(derRepresentation: signature.derRepresentation).rawRepresentation == signature.rawRepresentation)
    try expect(try P256.Signing.PrivateKey(pemRepresentation: key.pemRepresentation).x963Representation == key.x963Representation)
    try expect(try P256.Signing.PublicKey(derRepresentation: key.publicKey.derRepresentation).x963Representation == key.publicKey.x963Representation)
    if #available(iOS 16.0, macOS 13.0, *) {
      try expect(key.publicKey.compressedRepresentation == bytes("03" + x))
      try expect(try P256.Signing.PublicKey(compressedRepresentation: bytes("03" + x)).rawRepresentation == key.publicKey.rawRepresentation)
    }

    let one = P384.KeyAgreement.PrivateKey(), two = P384.KeyAgreement.PrivateKey()
    try expect(try one.sharedSecretFromKeyAgreement(with: two.publicKey) == two.sharedSecretFromKeyAgreement(with: one.publicKey))
    let large = P521.Signing.PrivateKey()
    try expect(large.publicKey.isValidSignature(try large.signature(for: text), for: text) && large.rawRepresentation.count == 66)
  }
}

@_cdecl("newer_invalid_keys")
public func invalidKeys() -> Int32 {
  run {
    let key = P256.Signing.PrivateKey(), zero = Data(count: 32)
    try expectCore(-1) { try P256.Signing.PrivateKey(rawRepresentation: Data(count: 31)) }
    try expectCore(-22) { try P256.Signing.PrivateKey(rawRepresentation: zero) }
    try expectCore(-7) { try P256.Signing.PrivateKey(x963Representation: Data()) }
    try expectCore(-170) { try P256.Signing.PrivateKey(x963Representation: key.x963Representation.dropLast()) }
    try expect(.incorrectParameterSize) { try P256.Signing.PublicKey(rawRepresentation: zero) }
    try expect(.invalidParameter) { try P256.Signing.PublicKey(x963Representation: Data(count: 65)) }
    try expect(.incorrectParameterSize) { try P256.Signing.PublicKey(x963Representation: Data([4]) + Data(count: 64)) }
    try expect(CryptoKitASN1Error.invalidPEMDocument) { try P256.Signing.PrivateKey(pemRepresentation: "") }
    try expect(CryptoKitASN1Error.truncatedASN1Field) { try P256.Signing.ECDSASignature(derRepresentation: Data()) }
    try expect(.incorrectKeySize) { try Curve25519.Signing.PrivateKey(rawRepresentation: Data(count: 33)) }
    let agreement = Curve25519.KeyAgreement.PrivateKey()
    try expectCore(-7) { try agreement.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: zero)) }
  }
}

@_cdecl("newer_encapsulation")
public func encapsulation() -> Int32 {
  run {
    if #available(iOS 17.0, macOS 14.0, *) {
      let key = P256.KeyAgreement.PrivateKey(), suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
      var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: text)
      var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: text, encapsulatedKey: sender.encapsulatedKey)
      let sealed = try sender.seal(text, authenticating: Data([1]))
      try expect(.authenticationFailure) { try recipient.open(sealed) }
      try expect(try recipient.open(sealed, authenticating: Data([1])) == text)
    }
    guard #available(iOS 26.0, macOS 26.0, *) else {
      return
    }
    let seed = Data(0...63)
    let key = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil), result = try key.publicKey.encapsulate()
    try expect(SHA256.hash(data: key.publicKey.rawRepresentation) == bytes("0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"))
    try expect(try key.decapsulate(result.encapsulated) == result.sharedSecret && result.encapsulated.count == 1088)
    try expectCore(-7) { try key.decapsulate(Data(count: 5)) }
    let signer = try MLDSA65.PrivateKey(seedRepresentation: seed.prefix(32), publicKey: nil), signature = try signer.signature(for: text)
    try expect(SHA256.hash(data: signer.publicKey.rawRepresentation) == bytes("d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"))
    try expect(signer.publicKey.isValidSignature(signature, for: text) && !signer.publicKey.isValidSignature(signature, for: text, context: seed))
    let hybrid = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed.prefix(32), publicKey: nil), shared = try hybrid.publicKey.encapsulate()
    try expect(SHA256.hash(data: hybrid.publicKey.rawRepresentation) == bytes("c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b"))
    try expect(try hybrid.decapsulate(shared.encapsulated) == shared.sharedSecret)
  }
}

@_cdecl("newer_enclave")
public func enclave() -> Int32 {
  run {
    try expect(SecureEnclave.isAvailable)
    let key = try SecureEnclave.P256.Signing.PrivateKey(), again = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: key.dataRepresentation)
    try expect(key.publicKey.isValidSignature(try again.signature(for: text), for: text))
    let agreement = try SecureEnclave.P256.KeyAgreement.PrivateKey(), other = P256.KeyAgreement.PrivateKey()
    try expect(try agreement.sharedSecretFromKeyAgreement(with: other.publicKey) == other.sharedSecretFromKeyAgreement(with: agreement.publicKey))
    do {
      _ = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: text)
      throw Failure(line: #line)
    } catch let error as NSError where error.domain == "CryptoTokenKit" {
      try expect(error.code == -3)
    }
    if #available(iOS 26.0, macOS 26.0, *) {
      let encapsulating = try SecureEnclave.MLKEM768.PrivateKey(), result = try encapsulating.publicKey.encapsulate()
      try expect(try encapsulating.decapsulate(result.encapsulated) == result.sharedSecret)
    }
  }
}

private final class Settings: ObservableObject {
  @Published var name = "a"
  @Published private(set) var count = 0

  func increase() {
    count += 1
  }
}

private struct Rejected: Error {}

@_cdecl("newer_publishers")
public func publishers() -> Int32 {
  run {
    var subscriptions = Set<AnyCancellable>(), names: [String] = [], changes = 0
    let settings = Settings()
    settings.$name.sink { names.append($0) }.store(in: &subscriptions)
    settings.objectWillChange.sink { changes += 1 }.store(in: &subscriptions)
    settings.name = "b"
    settings.increase()
    try expect(names == ["a", "b"] && changes == 2 && settings.count == 1)

    let numbers = PassthroughSubject<Int, Never>(), letters = CurrentValueSubject<String, Never>("x")
    var latest: [String] = [], merged: [String] = []
    numbers.combineLatest(letters).map { "\($0)\($1)" }.sink { latest.append($0) }.store(in: &subscriptions)
    numbers.map(String.init).merge(with: letters).sink { merged.append($0) }.store(in: &subscriptions)
    numbers.send(1)
    letters.send("y")
    subscriptions.removeAll()
    numbers.send(2)
    try expect(latest == ["1x", "1y"] && merged == ["x", "1", "y"])

    var attempts = 0, values: [Int] = [], end: Subscribers.Completion<Rejected>?
    let cancellable = Deferred { () -> AnyPublisher<Int, Rejected> in
      attempts += 1
      return attempts < 3 ? Fail(error: Rejected()).eraseToAnyPublisher() : (1...4).publisher.setFailureType(to: Rejected.self).eraseToAnyPublisher()
    }.retry(5).filter { $0 % 2 == 0 }.collect().flatMap { $0.publisher.setFailureType(to: Rejected.self) }.sink { end = $0 } receiveValue: { values.append($0) }
    cancellable.cancel()
    guard case .finished? = end else {
      throw Failure(line: #line)
    }
    try expect(attempts == 3 && values == [2, 4])
  }
}

private final class Observed: NSObject {
  @objc dynamic var level = 1
}

@_cdecl("newer_foundation_publishers")
public func foundationPublishers() -> Int32 {
  run {
    let observed = Observed(), name = Notification.Name("unidbg.newer")
    var levels: [Int] = [], posted: [Int] = [], decoded: [String: Int] = [:]
    var subscriptions = Set<AnyCancellable>()
    observed.publisher(for: \.level).sink { levels.append($0) }.store(in: &subscriptions)
    observed.level = 5
    NotificationCenter.default.publisher(for: name).compactMap { $0.object as? Int }.sink { posted.append($0) }.store(in: &subscriptions)
    NotificationCenter.default.post(name: name, object: 7)
    Just(Data(#"{"a":1}"#.utf8)).decode(type: [String: Int].self, decoder: JSONDecoder()).replaceError(with: [:]).sink { decoded = $0 }.store(in: &subscriptions)
    try expect(levels == [1, 5] && posted == [7] && decoded == ["a": 1])

    var ticks = 0
    Timer.publish(every: 0.01, on: .main, in: .common).autoconnect().prefix(2).sink { _ in ticks += 1 }.store(in: &subscriptions)
    let deadline = Date(timeIntervalSinceNow: 10)
    while ticks < 2 && deadline.timeIntervalSinceNow > 0 {
      RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.01))
    }
    try expect(ticks == 2)

    let queue = DispatchQueue(label: "newer"), key = DispatchSpecificKey<Int>(), done = DispatchSemaphore(value: 0), seen = Box<[Int]>([])
    queue.setSpecific(key: key, value: 3)
    [1, 2].publisher.subscribe(on: DispatchQueue.global()).delay(for: .milliseconds(10), scheduler: queue).sink { _ in done.signal() } receiveValue: {
      seen.value.append($0 * (DispatchQueue.getSpecific(key: key) ?? 0))
    }.store(in: &subscriptions)
    try expect(done.wait(timeout: .now() + 10) == .success && seen.value == [3, 6])
  }
}

@_cdecl("newer_publisher_values")
public func publisherValues() -> Int32 {
  runTask {
    var sum = 0
    for await value in (1...10).publisher.values {
      sum += value
    }
    try expect(sum == 55)
    let future = Future<Int, Never> { promise in
      DispatchQueue.global().asyncAfter(deadline: .now() + 0.01) {
        promise(.success(8))
      }
    }
    let value = await future.value
    try expect(value == 8)
  }
}
