import CryptoKit
import Foundation

// Makes a key for an encrypted image in the directory given, and what an IPSW has in its place: that key encrypted for another one,
// which Apple gives everybody. The files are image.key, response.json and private.pem.

let directory = URL(fileURLWithPath: CommandLine.arguments[1])
let imageKey = Data(SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) })
let receiver = P256.KeyAgreement.PrivateKey()
var sender = try HPKE.Sender(recipientKey: receiver.publicKey, ciphersuite: .P256_SHA256_AES_GCM_256, info: Data())
let wrapped = try sender.seal(imageKey)
let response = ["enc-request": sender.encapsulatedKey.base64EncodedString(), "wrapped-key": wrapped.base64EncodedString()]
try imageKey.write(to: directory.appendingPathComponent("image.key"))
try JSONSerialization.data(withJSONObject: response).write(to: directory.appendingPathComponent("response.json"))
try (receiver.pemRepresentation + "\n").write(to: directory.appendingPathComponent("private.pem"), atomically: true, encoding: .ascii)
