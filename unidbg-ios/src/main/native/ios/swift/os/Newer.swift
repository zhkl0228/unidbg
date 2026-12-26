// What the overlay of the os module has since its sources were last open, with Swift 5.2. The messages of a Logger are those of
// OSLog in the sources of Swift. What a program gets inlined, such as the functions of a Logger that log, is not here.

import Darwin
import _SwiftOSOverlayShims

public struct Logger: @unchecked Sendable {

  @usableFromInline
  internal let logObject: OSLog

  public static var disabled: Logger {
    return Logger(.disabled)
  }

  public init(subsystem: String, category: String) {
    logObject = OSLog(subsystem: subsystem, category: category)
  }

  public init() {
    logObject = .default
  }

  public init(_ logObj: OSLog) {
    logObject = logObj
  }

  public func isEnabled(type: OSLogType) -> Bool {
    return logObject.isEnabled(type: type)
  }

}

extension OSLog.Category {
  public static let dynamicTracing = OSLog.Category(string: "DynamicTracing")
  public static let dynamicStackTracing = OSLog.Category(string: "DynamicStackTracing")
}

public enum OSSignpostAnimationBegin {
  case animationBegin
}

@usableFromInline
internal func animationBeginSignpostHelper(dso: UnsafeRawPointer, log: OSLog, name: StaticString, signpostID: OSSignpostID,
    formatStringPointer: UnsafePointer<CChar>, arguments: [CVarArg]) {
  guard log.signpostsEnabled && signpostID != .invalid && signpostID != .null else {
    return
  }
  let returnAddress = _swift_os_log_return_address()
  name.withUTF8Buffer { name in
    name.withMemoryRebound(to: CChar.self) { name in
      withVaList(arguments) { arguments in
        _swift_os_signpost_with_format(dso, returnAddress, log, .begin, name.baseAddress!, signpostID.rawValue, formatStringPointer, arguments)
      }
    }
  }
}

public struct OSSignposter: @unchecked Sendable {

  @usableFromInline
  internal let logHandle: OSLog

  public var isEnabled: Bool {
    return logHandle.signpostsEnabled
  }

  public static var disabled: OSSignposter {
    return OSSignposter(logHandle: .disabled)
  }

  public init(subsystem: String, category: String) {
    logHandle = OSLog(subsystem: subsystem, category: category)
  }

  public init(subsystem: String, category: OSLog.Category) {
    logHandle = OSLog(subsystem: subsystem, category: category)
  }

  public init() {
    logHandle = .default
  }

  public init(logHandle: OSLog) {
    self.logHandle = logHandle
  }

  public init(logger: Logger) {
    logHandle = logger.logObject
  }

  @inlinable
  public func makeSignpostID() -> OSSignpostID {
    return OSSignpostID(log: logHandle)
  }

  @inlinable
  public func makeSignpostID(from object: AnyObject) -> OSSignpostID {
    return OSSignpostID(log: logHandle, object: object)
  }

}

@usableFromInline
internal enum OSSignpostError {
  case doubleEnd
  case none
}

public class OSSignpostIntervalState: Codable, @unchecked Sendable {

  @usableFromInline
  internal final let signpostID: OSSignpostID
  private var isOpen: Bool
  private let lock = OSAllocatedUnfairLock<Void>()

  @usableFromInline
  internal init(id: OSSignpostID, isOpen: Bool = true) {
    signpostID = id
    self.isOpen = isOpen
  }

  @inlinable
  public static func beginState(id: OSSignpostID) -> OSSignpostIntervalState {
    return OSSignpostIntervalState(id: id)
  }

  private enum CodingKeys: CodingKey {
    case signpostID
    case isOpen
  }

  public required init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    signpostID = OSSignpostID(try container.decode(UInt64.self, forKey: .signpostID))
    isOpen = try container.decode(Bool.self, forKey: .isOpen)
  }

  public func encode(to encoder: Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(signpostID.rawValue, forKey: .signpostID)
    try container.encode(lock.locked { isOpen }, forKey: .isOpen)
  }

  // Returns whether the interval was open
  fileprivate func close() -> Bool {
    return lock.locked {
      defer {
        isOpen = false
      }
      return isOpen
    }
  }

}

@usableFromInline
internal func checkForErrorAndConsumeState(state: OSSignpostIntervalState) -> OSSignpostError {
  return state.close() ? .none : .doubleEnd
}

public struct OSAllocatedUnfairLockFlags: OptionSet, Sendable {

  public let rawValue: UInt32

  public init(rawValue: UInt32) {
    self.rawValue = rawValue
  }

  public static let adaptiveSpin = OSAllocatedUnfairLockFlags(rawValue: 0x40000) // OS_UNFAIR_LOCK_FLAG_ADAPTIVE_SPIN

  @usableFromInline
  internal var _translatedValue: __os_unfair_lock_flags_t {
    return __os_unfair_lock_flags_t(rawValue: rawValue)
  }

}

@frozen
public struct OSAllocatedUnfairLock<State>: @unchecked Sendable {

  internal let __lock: ManagedBuffer<State, os_unfair_lock>

  @frozen
  public enum Ownership {
    case owner
    case notOwner
  }

}

extension OSAllocatedUnfairLock where State == () {

  fileprivate init() {
    __lock = .create(minimumCapacity: 1) { buffer in
      buffer.withUnsafeMutablePointerToElements { $0.initialize(to: os_unfair_lock()) }
    }
  }

  fileprivate func locked<R>(_ body: () -> R) -> R {
    return __lock.withUnsafeMutablePointerToElements { lock in
      os_unfair_lock_lock(lock)
      defer {
        os_unfair_lock_unlock(lock)
      }
      return body()
    }
  }

}
