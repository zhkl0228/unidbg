import CoreGraphics
import Dispatch
import Foundation
import Observation
import Synchronization
import UniformTypeIdentifiers
import os
import simd

// What the Swift libraries have had since iOS 15. A function returns 0, or the line of what is not as it should be. They run the same on a Mac.

struct Failure: Error {
  let line: Int32
}

func expect(_ condition: Bool, line: Int32 = #line) throws {
  if !condition {
    throw Failure(line: line)
  }
}

func run(_ body: () throws -> Void) -> Int32 {
  do {
    try body()
    return 0
  } catch let failure as Failure {
    return failure.line
  } catch {
    print("unexpected error: \(error)")
    return -1
  }
}

func runTask(_ body: @escaping @Sendable () async throws -> Void) -> Int32 {
  let result = Box<Int32>(-1)
  let done = DispatchSemaphore(value: 0)
  Task.detached {
    do {
      try await body()
      result.value = 0
    } catch let failure as Failure {
      result.value = failure.line
    } catch {
      print("unexpected error: \(error)")
    }
    done.signal()
  }
  return done.wait(timeout: .now() + 30) == .success ? result.value : -2
}

final class Box<T>: @unchecked Sendable {
  var value: T

  init(_ value: T) {
    self.value = value
  }
}

// MARK: The language

private nonisolated(unsafe) var destroyed = 0

private struct Resource: ~Copyable {
  let name: String

  deinit {
    destroyed += 1
  }
}

private enum Holder<T: ~Copyable>: ~Copyable {
  case empty
  case some(T)
}

private struct Pack<each T> {
  let values: (repeat each T)
}

private func count<each T>(_ values: repeat each T) -> Int {
  var count = 0
  for _ in repeat each values {
    count += 1
  }
  return count
}

private protocol Shape<Side> {
  associatedtype Side
  var side: Side { get }
}

private struct Square: Shape {
  let side: Int
}

@_cdecl("newer_language")
public func language() -> Int32 {
  run {
    destroyed = 0
    do {
      let holder = Holder.some(Resource(name: "a"))
      switch consume holder {
      case .some(let resource):
        try expect(resource.name == "a" && destroyed == 0)
      case .empty:
        try expect(false)
      }
    }
    try expect(destroyed == 1)
    try expect(count(1, "b", 2.0) == 3)
    guard #available(iOS 18, macOS 15, *) else { return }
    try expect(Pack<Int, String>(values: (1, "a")).values.1 == "a")
    let shapes: [any Shape<Int>] = [Square(side: 4)]
    try expect(shapes[0].side == 4 && "\(type(of: shapes))".contains("Shape"))
    try expect("\(Int128(1) << 100)" == "1267650600228229401496703205376")
    let length = Duration.seconds(3) + .milliseconds(500)
    try expect(length.components.seconds == 3 && "\(length)" == "3.5 seconds")
  }
}

@_cdecl("newer_regex")
public func regex() -> Int32 {
  run {
    guard #available(iOS 16, macOS 13, *) else { return }
    let match = "aa 12-xy".firstMatch(of: #/(\d+)-(?<name>\w+)/#)
    try expect(match?.1 == "12" && match?.name == "xy")
    let made = try Regex("([a-z]+)([0-9]*)")
    try expect("ab12 c3 d".matches(of: made).map { String($0.output[1].substring!) } == ["ab", "c", "d"])
    try expect("a-b--c".split(separator: #/-+/#) == ["a", "b", "c"] && "a.b.c".replacing(".", with: "") == "abc")
  }
}

// MARK: Dispatch and os

@_cdecl("newer_queues")
public func queues() -> Int32 {
  run {
    let queue = DispatchQueue(label: "a queue")
    let value = Box(0)
    let item = DispatchWorkItem { value.value += 7 }
    queue.async(execute: item)
    item.wait()
    try expect(value.value == 7)
    try expect(queue.sync { value.value + 1 } == 8)
    let cancelled = DispatchWorkItem(qos: .utility, flags: .enforceQoS) { value.value = 0 }
    cancelled.cancel()
    queue.async(execute: cancelled)
    queue.async(flags: .barrier) { value.value += 1 }
    queue.sync {}
    try expect(cancelled.isCancelled && value.value == 8)

    let done = DispatchSemaphore(value: 0)
    for qos in [DispatchQoS.QoSClass.background, .utility, .default, .userInitiated, .userInteractive] {
      DispatchQueue.global(qos: qos).async { done.signal() }
      try expect(done.wait(timeout: .now() + 10) == .success)
    }
    let start = DispatchTime.now()
    DispatchQueue.global().asyncAfter(deadline: start + .milliseconds(20)) { done.signal() }
    try expect(done.wait(timeout: start + 10) == .success && DispatchTime.now() >= start + .milliseconds(20))
    DispatchQueue.global().asyncAfter(wallDeadline: .now() + 0.01) { done.signal() }
    try expect(done.wait(wallTimeout: .now() + 10) == .success)
    try expect(done.wait(timeout: .now() + 0.01) == .timedOut)

    let group = DispatchGroup()
    let sum = Sum()
    for i in 1...4 {
      DispatchQueue.global().async(group: group) { sum.add(i) }
    }
    group.notify(queue: queue) { done.signal() }
    try expect(done.wait(timeout: .now() + 10) == .success && sum.value == 10)
    DispatchQueue.concurrentPerform(iterations: 5) { sum.add($0) }
    try expect(sum.value == 20)

    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.setEventHandler { done.signal() }
    timer.schedule(deadline: .now(), repeating: .milliseconds(5))
    timer.resume()
    for _ in 1...3 {
      try expect(done.wait(timeout: .now() + 10) == .success)
    }
    timer.cancel()

    let key = DispatchSpecificKey<String>()
    queue.setSpecific(key: key, value: "specific")
    try expect(queue.sync { DispatchQueue.getSpecific(key: key) } == "specific" && DispatchQueue.getSpecific(key: key) == nil)
    var data = DispatchData.empty
    data.append([1, 2, 3].withUnsafeBytes { DispatchData(bytes: $0) })
    try expect(data.count == 24)
    guard #available(iOS 17, macOS 14, *) else { return }
    try expect(queue.asyncAndWait { 5 } == 5)
  }
}

private final class Sum: @unchecked Sendable {
  private let queue = DispatchQueue(label: "sum")
  private var sum = 0

  func add(_ value: Int) {
    queue.sync { sum += value }
  }

  var value: Int { queue.sync { sum } }
}

// What goes to the standard error, where the log is. On a Mac this takes OS_ACTIVITY_DT_MODE in the environment
private func errorOutput(of body: () -> Void) throws -> String {
  let name = "/tmp/newer_swift_logs"
  let output = open(name, O_CREAT | O_TRUNC | O_WRONLY, 0o644)
  let previous = dup(STDERR_FILENO)
  dup2(output, STDERR_FILENO)
  body()
  dup2(previous, STDERR_FILENO)
  close(previous)
  close(output)
  defer { unlink(name) }
  return try String(contentsOfFile: name, encoding: .utf8)
}

private struct Named: CustomStringConvertible {
  let description = "its description"
}

@_cdecl("newer_logs")
public func logs() -> Int32 {
  run {
    let logger = Logger(subsystem: "com.github.unidbg", category: "test")
    let lines = try errorOutput(of: {
      logger.info("an info \(5) \("shown", privacy: .public) \(1.5, format: .fixed(precision: 2)) \("a", align: .right(columns: 8))")
      logger.error("an error \(UInt(255), format: .hex(includePrefix: true)) \(true) \(Named()) \([1, 2]) \(NSNumber(value: 6)) \("private", privacy: .private)")
      logger.debug("not shown")
      Logger(.disabled).fault("not shown")
      logger.log(level: .fault, "a fault \(Int64.min) \(UInt8.max) \(Float(0.5)) \("\u{4e2d}")")
      os_log("an old one %d %@ %{public}s", log: .default, type: .info, 3, "text" as NSString, "string")
      errno = ENOENT
      os_log("%m %.2f %*d %.3s", 1.5, 3, 7, "abcdef")
    }).split(separator: "\n")
    try expect(lines.count == 5)
    try expect(lines[0].hasSuffix("test] an info 5 shown 1.50        a"))
    try expect(lines[1].hasSuffix("test] an error 0xff true its description [1, 2] 6 private"))
    try expect(lines[2].hasSuffix("test] a fault -9223372036854775808 255 0.500000 \u{4e2d}"))
    try expect(lines[3].hasSuffix("] an old one 3 text string"))
    try expect(lines[4].hasSuffix("] No such file or directory 1.50   7 abc"))
    let signposter = OSSignposter(logger: logger)
    let state = signposter.beginInterval("an interval", id: signposter.makeSignpostID())
    signposter.endInterval("an interval", state)
    guard #available(iOS 16, macOS 13, *) else { return }
    let lock = OSAllocatedUnfairLock(initialState: 1)
    try expect(lock.withLock { $0 += 1; return $0 } == 2)
    try expect(lock.withLockIfAvailable { $0 } == 2)
  }
}

// MARK: Concurrency

private actor Counter {
  private(set) var count = 0

  func add(_ value: Int) {
    count += value
  }
}

#if QUEUE_IS_EXECUTOR
private typealias ExecutorQueue = DispatchSerialQueue
#else
// What takes its place in a program that is for older systems too
private final class ExecutorQueue: SerialExecutor {
  private let queue: DispatchQueue

  init(label: String) {
    queue = DispatchQueue(label: label)
  }

  func enqueue(_ job: UnownedJob) {
    queue.async { job.runSynchronously(on: self.asUnownedSerialExecutor()) }
  }

  func asUnownedSerialExecutor() -> UnownedSerialExecutor {
    UnownedSerialExecutor(ordinary: self)
  }

  func check() {
    dispatchPrecondition(condition: .onQueue(queue))
  }
}
#endif

@available(iOS 17, macOS 14, *)
private actor OnQueue {
  private let queue = ExecutorQueue(label: "of an actor")
  nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

  func isOnQueue() -> Bool {
#if QUEUE_IS_EXECUTOR
    dispatchPrecondition(condition: .onQueue(queue))
#else
    queue.check()
#endif
    return true
  }
}

private enum Request {
  @TaskLocal static var name = "none"
}

@_cdecl("newer_tasks")
public func tasks() -> Int32 {
  runTask {
    let counter = Counter()
    await withTaskGroup(of: Void.self) { group in
      for i in 1...4 {
        group.addTask { await counter.add(i) }
      }
    }
    try expect(await counter.count == 10)
    let stream = AsyncStream<Int> { continuation in
      for i in 1...3 {
        continuation.yield(i)
      }
      continuation.finish()
    }
    var values: [Int] = []
    for await value in stream {
      values.append(value)
    }
    try expect(values == [1, 2, 3])
    let name = await Request.$name.withValue("a name") { await Task { Request.name }.value }
    try expect(name == "a name" && Request.name == "none")
    let sleeper = Task { try await Task.sleep(nanoseconds: 60_000_000_000) }
    sleeper.cancel()
    if case .success = await sleeper.result {
      try expect(false)
    }
    async let first = counter.count
    async let second = counter.count
    try expect(await first + second == 20)
    guard #available(iOS 17, macOS 14, *) else { return }
    await withDiscardingTaskGroup { group in
      group.addTask { await counter.add(5) }
    }
    try expect(await counter.count == 15)
    let clock = ContinuousClock()
    let length = try await clock.measure { try await Task.sleep(for: .milliseconds(20)) }
    try expect(length >= .milliseconds(20))
    try await Task.sleep(until: SuspendingClock.now + .milliseconds(5), clock: .suspending)
    try expect(await OnQueue().isOnQueue())
  }
}

@available(iOS 17, macOS 14, *)
@Observable private final class Model {
  var name = "a"
  var other = 1
}

@_cdecl("newer_observation")
public func observation() -> Int32 {
  run {
    guard #available(iOS 17, macOS 14, *) else { return }
    let model = Model()
    let changes = Box(0)
    withObservationTracking { _ = model.name } onChange: { changes.value += 1 }
    model.other = 2
    try expect(changes.value == 0)
    model.name = "b"
    try expect(changes.value == 1 && model.name == "b")
  }
}

@_cdecl("newer_synchronization")
public func synchronization() -> Int32 {
  run {
    guard #available(iOS 18, macOS 15, *) else { return }
    let mutex = Mutex(1)
    let atomic = Atomic<Int>(0)
    DispatchQueue.concurrentPerform(iterations: 50) { _ in
      mutex.withLock { $0 += 1 }
      atomic.add(2, ordering: .relaxed)
    }
    try expect(mutex.withLock { $0 } == 51 && atomic.load(ordering: .sequentiallyConsistent) == 100)
    try expect(atomic.compareExchange(expected: 100, desired: 7, ordering: .acquiringAndReleasing) == (true, 100))
  }
}

// MARK: Graphics

@_cdecl("newer_graphics")
public func graphics() -> Int32 {
  run {
    let rect = CGRect(x: 1, y: 2, width: 30, height: 40)
    try expect(rect.midX == 16 && rect.insetBy(dx: 5, dy: 5).size == CGSize(width: 20, height: 30))
    let (slice, rest) = rect.divided(atDistance: 10, from: .minXEdge)
    try expect(slice == CGRect(x: 1, y: 2, width: 10, height: 40) && rest == CGRect(x: 11, y: 2, width: 20, height: 40))
    try expect(CGRect(dictionaryRepresentation: rect.dictionaryRepresentation) == rect)
    try expect(CGAffineTransform(scaleX: 2, y: 3).concatenating(.identity) == CGAffineTransform(scaleX: 2, y: 3))
    let copy = try JSONDecoder().decode(CGRect.self, from: JSONEncoder().encode(rect))
    try expect(copy == rect && "\(CGPoint(x: 1, y: 2.5))" == "(1.0, 2.5)")
    let length: CGFloat = 2
    try expect(length.squareRoot() == CGFloat(2.0.squareRoot()) && pow(length, 3) == 8 && max(length, 3) == 3 && Double(length * 1.5) == 3)
    let vector = simd_normalize(SIMD3<Float>(0, 3, 4))
    try expect(abs(simd_length(vector) - 1) < 1e-6 && simd_dot(vector, SIMD3(1, 0, 0)) == 0)
    let matrix = simd_float4x4(diagonal: SIMD4(1, 2, 4, 8))
    try expect(matrix.inverse * matrix == matrix_identity_float4x4 && matrix.determinant == 64)
    let turn = simd_quatf(angle: .pi / 2, axis: SIMD3(0, 0, 1)).act(SIMD3<Float>(1, 0, 0))
    try expect(simd_distance(turn, SIMD3(0, 1, 0)) < 1e-6)
  }
}

// MARK: Foundation

private struct Person: Codable, Equatable {
  var name: String
  var born: Date
  var home: URL?
  var tags: [String: [Int]]
}

@_cdecl("newer_values")
public func values() -> Int32 {
  run {
    var data = Data([1, 2, 3])
    data.append(4)
    try expect(data.base64EncodedString() == "AQIDBA==" && Data(base64Encoded: "AQIDBA==") == data && data[1...].first == 2)
    let person = Person(name: "a", born: Date(timeIntervalSince1970: 86400), home: URL(string: "https://a.b"), tags: ["x": [1, 2]])
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    encoder.dateEncodingStrategy = .iso8601
    let text = String(decoding: try encoder.encode(person), as: UTF8.self)
    try expect(text == #"{"born":"1970-01-02T00:00:00Z","home":"https://a.b","name":"a","tags":{"x":[1,2]}}"#)
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    try expect(try decoder.decode(Person.self, from: Data(text.utf8)) == person)
    try expect(try PropertyListDecoder().decode(Person.self, from: PropertyListEncoder().encode(person)) == person)

    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    let date = calendar.date(from: DateComponents(year: 2024, month: 2, day: 29))!
    try expect(calendar.component(.weekday, from: date) == 5 && calendar.range(of: .day, in: .month, for: date) == 1..<30)
    try expect(calendar.date(byAdding: .year, value: 1, to: date) == calendar.date(from: DateComponents(year: 2025, month: 2, day: 28)))
    try expect(calendar.isDate(date, inSameDayAs: date + 3600) && DateInterval(start: date, duration: 60).contains(date + 60))

    try expect(String(format: "%05d %@ %.2f", 42, "z", 1.5) == "00042 z 1.50" && "a,b".components(separatedBy: ",") == ["a", "b"])
    try expect(" a ".trimmingCharacters(in: .whitespaces) == "a" && "Ab".caseInsensitiveCompare("aB") == .orderedSame)
    try expect(NSNumber(value: 3) as? Int == 3 && [1, "a"] as NSArray == [1, "a"] && Decimal(string: "0.1")! + Decimal(string: "0.2")! == Decimal(string: "0.3")!)
    let key = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    try expect(key.uuidString.hasSuffix("1") && UUID() != UUID())

    var string = AttributedString("a link")
    string[string.range(of: "link")!].link = URL(string: "https://a.b")
    try expect(string.runs.count == 2 && String(string.characters) == "a link")
    try expect(NSAttributedString(string).length == 6)
    guard #available(iOS 17, macOS 14, *) else { return }
    try expect(key < UUID(uuidString: "00000000-0000-0000-0000-000000000100")!)
  }
}

@_cdecl("newer_urls")
public func urls() -> Int32 {
  run {
    guard #available(iOS 16, macOS 13, *) else { return }
    let site = URL(string: "https://a.b")!
    let page = URL(string: "https://a.b/x/?q=1#f")!
    let relative = URL(string: "r", relativeTo: URL(string: "https://a.b/c/d"))!
    try expect(site.appending(path: "p").absoluteString == "https://a.b/p" && site.appending(path: "/p/").absoluteString == "https://a.b/p/")
    try expect(site.appending(path: "").absoluteString == "https://a.b/" && page.appending(path: "p//q").absoluteString == "https://a.b/x/p//q?q=1#f")
    try expect(site.appending(path: "a b%?#é;:@&=+$,[]").absoluteString == "https://a.b/a%20b%25%3F%23%C3%A9;:@&=+$,%5B%5D")
    try expect(relative.appending(path: "p").relativeString == "r/p" && relative.appending(path: "..").absoluteString == "https://a.b/c/")
    try expect(URL(string: "x/y")!.appending(path: "p").absoluteString == "x/y/p" && URL(string: "?q")!.appending(path: "p").absoluteString == "./p?q")
    try expect(URL(string: "mailto:a@b")!.appending(path: "p").absoluteString == "mailto:a@b/p")
    try expect(site.appending(path: "p", directoryHint: .isDirectory).absoluteString == "https://a.b/p/")
    try expect(site.appending(path: "p/", directoryHint: .notDirectory).absoluteString == "https://a.b/p/")
    try expect(URL(string: "https://a.b/x//")!.appending(path: "//p").absoluteString == "https://a.b/x///p")
    try expect(site.appending(path: "p", directoryHint: .checkFileSystem).absoluteString == "https://a.b/p")
    try expect(site.appending(component: "/p/q").absoluteString == "https://a.b/%2Fp%2Fq")
    try expect(page.appending(components: "p/", "q").absoluteString == "https://a.b/x/p%2F/q?q=1#f")
    try expect(site.appending(components: "p", "q", directoryHint: .isDirectory).absoluteString == "https://a.b/p/q/")
    try expect(page.appending(queryItems: [URLQueryItem(name: "k", value: "v w&=+")]).absoluteString == "https://a.b/x/?q=1&k=v%20w%26%3D+#f")
    try expect(relative.appending(queryItems: [URLQueryItem(name: "a", value: nil)]).relativeString == "https://a.b/c/r?a")
    var changed = site
    changed.append(path: "a")
    changed.append(component: "b")
    changed.append(components: "c", "d")
    changed.append(queryItems: [])
    try expect(changed.absoluteString == "https://a.b/a/b/c/d?")

    let whole = URL(string: "https://us%20er:pa%2Fss@ex%2Dam.com:1/p%20a/?q%20=1#f%20g")!
    try expect(whole.user() == "us%20er" && whole.user(percentEncoded: false) == "us er")
    try expect(whole.password() == "pa%2Fss" && whole.password(percentEncoded: false) == "pa/ss")
    try expect(whole.host() == "ex%2Dam.com" && whole.host(percentEncoded: false) == "ex-am.com")
    try expect(whole.path() == "/p%20a/" && whole.path(percentEncoded: false) == "/p a/")
    try expect(whole.query() == "q%20=1" && whole.query(percentEncoded: false) == "q =1")
    try expect(whole.fragment() == "f%20g" && whole.fragment(percentEncoded: false) == "f g")
    try expect(site.path() == "" && site.query() == nil && site.fragment() == nil && site.user() == nil && relative.path() == "/c/r")
    try expect(URL(string: "https://[::1]:8/")!.host() == "::1" && URL(string: "file:///a%2Fb")!.host() == nil)
  }
}

@_cdecl("newer_invalid_urls")
public func invalidUrls() -> Int32 {
  run {
    guard #available(iOS 17, macOS 14, *) else { return }
    let expected = [
      "https://a.b/c d": "https://a.b/c%20d", "https://a.b/é?x y": "https://a.b/%C3%A9?x%20y", "https://a.b/%zz": "https://a.b/%25zz",
      "a b": "a%20b", "https://a b/": nil, "https://a.b/%20 x": "https://a.b/%2520%20x", "https://a.b/#a#b": "https://a.b/#a%23b",
      "https://u v:p@a.b:1/": "https://u%20v:p@a.b:1/", "https://bücher.example/": "https://xn--bcher-kva.example/",
    ]
    for (string, valid) in expected {
      let line = "invalid URL \(string): \(URL(string: string, encodingInvalidCharacters: true)?.absoluteString ?? "nil")"
      if URL(string: string, encodingInvalidCharacters: true)?.absoluteString != valid || URL(string: string, encodingInvalidCharacters: false) != nil {
        print(line)
        try expect(false)
      }
      try expect(URL(string: string)?.absoluteString == valid)
      try expect(URLComponents(string: string)?.string == valid && URLComponents(string: string, encodingInvalidCharacters: true)?.string == valid)
      try expect(URLComponents(string: string, encodingInvalidCharacters: false) == nil)
    }
    for string in ["https://a.b/c%20d?x#y", "a/b", "https://[::1]/", "mailto:a@b"] {
      try expect(URL(string: string, encodingInvalidCharacters: true)?.absoluteString == string)
      try expect(URL(string: string, encodingInvalidCharacters: false)?.absoluteString == string)
    }
    try expect(URL(string: "", encodingInvalidCharacters: true) == nil && URLComponents(string: "", encodingInvalidCharacters: false)?.string == "")
  }
}

@_cdecl("newer_file_urls")
public func fileUrls() -> Int32 {
  run {
    guard #available(iOS 16, macOS 13, *) else { return }
    let manager = FileManager.default
    let folder = URL.temporaryDirectory.appending(component: "newer_swift", directoryHint: .isDirectory)
    try? manager.removeItem(at: folder)
    try manager.createDirectory(at: folder, withIntermediateDirectories: true)
    let path = folder.path(percentEncoded: false)
    try expect(path.hasSuffix("/newer_swift/") && URL(filePath: path) == folder)
    try expect(!URL(filePath: String(path.dropLast())).hasDirectoryPath)
    try expect(URL(filePath: String(path.dropLast()), directoryHint: .checkFileSystem).hasDirectoryPath)
    try expect(URL(filePath: "/a", directoryHint: .isDirectory).absoluteString == "file:///a/")
    try expect(URL(filePath: "/a/", directoryHint: .notDirectory).absoluteString == "file:///a")
    try expect(URL(filePath: "b c", relativeTo: folder).relativeString == "b%20c" && URL(filePath: "b", relativeTo: folder) .path() == path + "b")
    try manager.createDirectory(at: folder.appending(path: "d"), withIntermediateDirectories: false)
    try expect(folder.appending(path: "d").absoluteString.hasSuffix("/d"))
    try expect(folder.appending(path: "d", directoryHint: .checkFileSystem).absoluteString.hasSuffix("/d/"))
    try expect(folder.appending(component: "d/e").absoluteString.hasSuffix("/d/e") && folder.appending(path: "é").absoluteString.hasSuffix("/e%CC%81"))
    try Data("text".utf8).write(to: folder.appending(path: "é"))
    try expect(try String(contentsOf: folder.appending(path: "é"), encoding: .utf8) == "text")
    try manager.removeItem(at: folder)
    try expect(URL.homeDirectory.path(percentEncoded: false) == NSHomeDirectory() + "/")
    try expect(URL.documentsDirectory == URL.homeDirectory.appending(path: "Documents/"))
    try expect(URL.cachesDirectory == URL.libraryDirectory.appending(path: "Caches/"))
    try expect(URL.applicationSupportDirectory.absoluteString.hasSuffix("/Library/Application%20Support/"))
    try expect(URL.currentDirectory().path() == URL(filePath: "").path() && URL.applicationDirectory.path() == "/Applications/")
    try expect(try URL(for: .documentDirectory, in: .userDomainMask) == .documentsDirectory)
    // The variable is the home directory of every user.
    try expect(URL.homeDirectory(forUser: "nobody knows")?.path == ProcessInfo.processInfo.environment["CFFIXED_USER_HOME"])
  }
}

@_cdecl("newer_locales")
public func locales() -> Int32 {
  run {
    guard #available(iOS 16, macOS 13, *) else { return }
    let german = Locale(identifier: "de_DE")
    try expect(german.language.languageCode == .german && german.region == .germany && german.language.region?.identifier == "DE")
    try expect(german.currency?.identifier == "EUR" && german.measurementSystem == .metric && german.firstDayOfWeek == .monday)
    try expect(german.hourCycle == .zeroToTwentyThree && german.numberingSystem == "latn" && german.collation == .standard)
    try expect(german.timeZone == nil && german.subdivision == nil && german.variant == nil)
    let american = Locale(identifier: "en_US_POSIX")
    try expect(american.hourCycle == .oneToTwelve && american.measurementSystem == .us && american.firstDayOfWeek == .sunday)
    try expect(american.variant == .posix && Locale(identifier: "en_GB").measurementSystem == .uk)
    let chinese = Locale.Language(identifier: "zh-Hant-HK")
    try expect(chinese.languageCode == .chinese && chinese.script == .hanTraditional && chinese.region == .hongKong)
    try expect(Locale.Language(identifier: "zh").script == .hanSimplified && Locale.Language(identifier: "zh").maximalIdentifier == "zh-Hans-CN")
    try expect(Locale.Language(identifier: "zh-Hans-CN").minimalIdentifier == "zh" && Locale.Language(identifier: "ar").characterDirection == .rightToLeft)
    try expect(Locale.Language(identifier: "en").isEquivalent(to: Locale.Language(identifier: "en-Latn-US")))
    try expect(Locale.Language(identifier: "en-US").parent == Locale.Language(identifier: "en") && Locale.Language(identifier: "en").parent == Locale.Language(identifier: "root"))
    try expect(Locale.Language(languageCode: .german).lineLayoutDirection == .topToBottom)

    var components = Locale.Components(languageCode: .arabic, languageRegion: .egypt)
    components.calendar = .buddhist
    components.numberingSystem = "latn"
    components.hourCycle = .zeroToEleven
    components.firstDayOfWeek = .tuesday
    components.region = .unitedStates
    components.timeZone = TimeZone(identifier: "Europe/Paris")
    let made = Locale(components: components)
    let parts = made.identifier.split(separator: "@") // the order of the keywords is another one here
    try expect(parts[0] == "ar_EG" && Set(parts[1].split(separator: ";")) == ["calendar=buddhist", "numbers=latn", "fw=tue", "hours=h11", "rg=uszzzz", "timezone=Europe/Paris"])
    try expect(made.region == .unitedStates && made.language.region == .egypt && made.firstDayOfWeek == .tuesday && made.hourCycle == .zeroToEleven)
    try expect(made.timeZone?.identifier == "Europe/Paris" && made.numberingSystem == "latn" && Locale.Components(locale: made) == components)
    try expect(Locale(identifier: "ar_EG").numberingSystem == "arab" && Locale(identifier: "ar_EG").availableNumberingSystems.count == 2)
    try expect(Locale(languageCode: .french, languageRegion: .canada).identifier == "fr_CA")
    try expect(Locale(identifier: "en-US").identifier(.icu) == "en_US" && Locale.identifier(.bcp47, from: "de_DE@collation=phonebook") == "de-DE-u-co-phonebk")
    try expect(Locale.identifier(.cldr, from: "en_US@calendar=buddhist") == "en_US_u_ca_buddhist" && Locale.identifier(.cldr, from: "") == "root")

    try expect(Locale.LanguageCode.german.identifier(.alpha3) == "deu" && Locale.LanguageCode("deu").identifier(.alpha2) == "de")
    try expect(Locale.LanguageCode.french.isISOLanguage && !Locale.LanguageCode("qq").isISOLanguage && Locale.LanguageCode.isoLanguageCodes.count > 400)
    try expect(Locale.Region.france.isISORegion && !Locale.Region("QQ").isISORegion && Locale.Region.france.continent?.identifier == "150")
    try expect(Locale.Region.unitedStates.containingRegion?.identifier == "021" && Locale.Region("021").subRegions.contains(.canada))
    try expect(Locale.Script.latin.isISOScript && Locale.Region.isoRegions.contains(.japan))
    try expect(Locale.Currency("usd").isISOCurrency && !Locale.Currency("abc").isISOCurrency && Locale.Currency.isoCurrencies.contains("EUR"))
    try expect(Locale.NumberingSystem.availableNumberingSystems.contains("arab") && Locale.Collation.availableCollations.contains("phonebook"))
    try expect(Locale.Collation.availableCollations(for: german.language).contains("phonebook"))
    let copy = try JSONDecoder().decode(Locale.Components.self, from: JSONEncoder().encode(components))
    try expect(copy == components)
  }
}

@_cdecl("newer_types")
public func types() -> Int32 {
  run {
    try expect(UTType(filenameExtension: "jpg") == .jpeg)
    try expect(UTType(mimeType: "application/json") == .json)
    try expect(UTType("public.png") == .png && UTType("unidbg.nothing") == nil)
    try expect(UTType.jpeg.identifier == "public.jpeg" && UTType.jpeg.preferredFilenameExtension == "jpeg")
    try expect(UTType.jpeg.conforms(to: .image) && !UTType.jpeg.conforms(to: .text))
    try expect(UTType.text.isSupertype(of: .html) && UTType.html.isSubtype(of: .text))
    try expect(UTType.png.supertypes.contains(.data) && UTType.png.tags[.filenameExtension] == ["png"])
    try expect(UTType.png.isDeclared && UTType.png.isPublic && !UTType.png.isDynamic)
    try expect("\(UTType.png)" == "public.png" && Set([UTType.png, .png, .jpeg]).count == 2)
    let encoded = try JSONEncoder().encode([UTType.pdf])
    try expect(try JSONDecoder().decode([UTType].self, from: encoded) == [.pdf])
    try expect(("file" as NSString).appendingPathExtension(for: .png) == "file.png")
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("unidbg_types.txt")
    try Data("x".utf8).write(to: url)
    defer { try? FileManager.default.removeItem(at: url) }
    try expect(try url.resourceValues(forKeys: [.contentTypeKey]).contentType == .plainText)
    try expect(url.deletingPathExtension().appendingPathExtension(for: .png).lastPathComponent == "unidbg_types.png")
  }
}

/// The classes that Foundation got after iOS 7 have types of their own in Swift.
@_cdecl("newer_formatters")
public func formatters() -> Int32 {
  run {
    let length = Measurement(value: 5, unit: UnitLength.kilometers)
    try expect(abs(length.converted(to: .miles).value - 3.10685596) < 1e-6)
    try expect(length > Measurement(value: 4999, unit: UnitLength.meters))
    try expect((length + Measurement(value: 500, unit: UnitLength.meters)).converted(to: .meters).value == 5500)
    try expect(length == Measurement(value: 5000, unit: UnitLength.meters))
    let data = try JSONEncoder().encode(length)
    try expect(try JSONDecoder().decode(Measurement<UnitLength>.self, from: data) == length)
    let measurements = MeasurementFormatter()
    measurements.locale = Locale(identifier: "en_US")
    measurements.unitOptions = .providedUnit
    measurements.unitStyle = .long
    try expect(measurements.string(from: length) == "5 kilometers")

    var name = PersonNameComponents()
    name.givenName = "Johnathan"
    name.familyName = "Appleseed"
    let names = PersonNameComponentsFormatter()
    names.locale = Locale(identifier: "en_US")
    try expect(names.string(from: name) == "Johnathan Appleseed")
    try expect(names.personNameComponents(from: "Johnathan Appleseed") == name)
    var other = name
    other.givenName = "John"
    try expect(name.givenName == "Johnathan" && other != name)

    let start = Date(timeIntervalSince1970: 1_700_000_000)
    let interval = DateInterval(start: start, duration: 3600)
    try expect(interval.contains(start + 60) && interval.end == start + 3600)
    let intervals = DateIntervalFormatter()
    intervals.locale = Locale(identifier: "en_US")
    intervals.timeZone = TimeZone(secondsFromGMT: 0)!
    intervals.dateStyle = .medium
    intervals.timeStyle = .none
    try expect(intervals.string(from: interval) == "Nov 14, 2023")
    let durations = DateComponentsFormatter()
    durations.unitsStyle = .positional
    try expect(durations.string(from: 3725) == "1:02:05")
    let relative = RelativeDateTimeFormatter()
    relative.locale = Locale(identifier: "en_US")
    try expect(relative.localizedString(fromTimeInterval: -7200) == "2 hours ago")
    let list = ListFormatter()
    list.locale = Locale(identifier: "en_US")
    try expect(list.string(from: ["a", "b", "c"]) == "a, b, and c")

    let activity = NSUserActivity(activityType: "com.unidbg.reading")
    activity.userInfo = ["page": 1]
    try expect(activity.userInfo?["page"] as? Int == 1)
    let provider = NSItemProvider(object: "text" as NSString)
    try expect(provider.registeredTypeIdentifiers == ["public.utf8-plain-text"] && provider.canLoadObject(ofClass: String.self))
    let done = DispatchSemaphore(value: 0)
    let loaded = Box("")
    _ = provider.loadObject(ofClass: String.self) { text, _ in
      loaded.value = text ?? ""
      done.signal()
    }
    try expect(done.wait(timeout: .now() + 20) == .success && loaded.value == "text")
  }
}
