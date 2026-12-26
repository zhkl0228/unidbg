import Foundation

// Functions that return 0 when the language, the overlay of Foundation and the tasks do what they should

private func check(_ condition: Bool) -> Int32 {
  condition ? 0 : 1
}

// MARK: The language

protocol Shape {
  var area: Double { get }
}

struct Square: Shape, Codable, Hashable {
  var side: Double
  var area: Double { side * side }
}

final class Box<T>: CustomStringConvertible {
  let value: T

  init(_ value: T) {
    self.value = value
  }

  var description: String { "Box(\(value))" }
}

enum Fault: Error {
  case bad(Int)
}

class Base: NSObject {
  @objc dynamic func name() -> String { "base" }
}

class Derived: Base {
  override func name() -> String { "derived " + super.name() }
}

let table: [String: Int] = ["a": 1, "b": 2]

@_cdecl("swift_strings")
public func strings() -> Int32 {
  let text = "héllo".uppercased() + String(3)
  return check(text == "HÉLLO3" && text.count == 6)
}

@_cdecl("swift_types")
public func types() -> Int32 {
  let square: Any = Square(side: 3)
  guard (square as? Shape)?.area == 9, !(square is CustomStringConvertible), table["b"] == 2 else {
    return 1
  }
  guard Mirror(reflecting: square).children.first?.label == "side", Box([1, 2]).description == "Box([1, 2])" else {
    return 2
  }
  return check(Set([Square(side: 1), Square(side: 1), Square(side: 2)]).count == 2)
}

@_cdecl("swift_errors")
public func errors() -> Int32 {
  do {
    throw Fault.bad(7)
  } catch Fault.bad(let number) {
    return check(number == 7)
  } catch {
    return 2
  }
}

@_cdecl("swift_objc")
public func objc() -> Int32 {
  check(Derived().name() == "derived base" && NSStringFromClass(Derived.self) == "SwiftFunctions.Derived")
}

// MARK: Foundation

@_cdecl("swift_json")
public func json() -> Int32 {
  do {
    let data = try JSONEncoder().encode([Square(side: 2)])
    let squares = try JSONDecoder().decode([Square].self, from: data)
    let object = try JSONSerialization.jsonObject(with: Data("{\"a\":[1,2]}".utf8)) as? [String: Any]
    return check(squares == [Square(side: 2)] && object?["a"] as? [Int] == [1, 2])
  } catch {
    return 2
  }
}

@_cdecl("swift_values")
public func values() -> Int32 {
  let formatter = DateFormatter()
  formatter.locale = Locale(identifier: "en_US_POSIX")
  formatter.timeZone = TimeZone(secondsFromGMT: 0)
  formatter.dateFormat = "yyyy-MM-dd"
  guard formatter.string(from: Date(timeIntervalSince1970: 0)) == "1970-01-01" else {
    return 1
  }
  let url = URL(string: "https://a.b/c?d=e")!
  guard url.host == "a.b", URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first?.value == "e" else {
    return 2
  }
  guard Data("abc".utf8).base64EncodedString() == "YWJj", UUID().uuidString.count == 36 else {
    return 3
  }
  guard String(format: "%05d %@ %.2f", 42, "x", 1.5) == "00042 x 1.50" else {
    return 4
  }
  return check("ab12".range(of: "[0-9]+", options: .regularExpression) != nil)
}

@_cdecl("swift_queues")
public func queues() -> Int32 {
  let queue = DispatchQueue(label: "queue")
  let group = DispatchGroup()
  var number = 5
  DispatchQueue.global().async(group: group) {
    queue.sync { number += 1 }
  }
  group.wait()
  return check(number == 6)
}

// Uses the metadata of the classes of libdispatch, where swift_queues only calls its functions
struct Worker {
  let queue: DispatchQueue
  var items: [DispatchWorkItem] = []
  var source: DispatchSourceTimer?
}

@_cdecl("swift_queue_types")
public func queueTypes() -> Int32 {
  let target = DispatchQueue(label: "target", qos: .utility)
  var worker = Worker(queue: DispatchQueue(label: "worker", qos: .userInitiated, attributes: .concurrent, target: target))
  guard Box(worker.queue).value === worker.queue, String(reflecting: type(of: worker.queue)).contains("queue") else {
    return 1
  }
  guard (worker.queue as Any) is DispatchQueue, worker.queue.label == "worker", ["a": worker.queue].count == 1 else {
    return 2
  }

  var runs = 0
  let item = DispatchWorkItem(qos: .utility, flags: .barrier) { runs += 1 }
  worker.items.append(item)
  let done = DispatchSemaphore(value: 0)
  item.notify(queue: target) { done.signal() }
  worker.queue.async(execute: item)
  guard item.wait(timeout: .now() + 20) == .success, done.wait(timeout: .now() + 20) == .success, runs == 1 else {
    return 3
  }
  let canceled = DispatchWorkItem(qos: .utility) { runs += 1 }
  canceled.cancel()
  worker.queue.sync(execute: canceled)
  guard canceled.isCancelled, runs == 1 else {
    return 4
  }

  let timer = DispatchSource.makeTimerSource(queue: target)
  timer.schedule(deadline: .now() + .milliseconds(10), repeating: .milliseconds(5))
  var ticks = 0
  timer.setEventHandler {
    ticks += 1
    if ticks == 3 {
      done.signal()
    }
  }
  timer.activate()
  worker.source = timer
  guard done.wait(timeout: .now() + 20) == .success else {
    return 5
  }
  timer.cancel()
  target.sync {}

  let key = DispatchSpecificKey<Int>()
  target.setSpecific(key: key, value: 7)
  guard worker.queue.sync(execute: { DispatchQueue.getSpecific(key: key) }) == 7 else {
    return 6
  }
  dispatchPrecondition(condition: .notOnQueue(target))
  var data = DispatchData.empty
  [UInt8](repeating: 1, count: 10).withUnsafeBytes { data.append($0) }
  return data.count == 10 && data.reduce(0, { $0 + Int($1) }) == 10 ? 0 : 7
}

// MARK: Tasks

private final class Outcome: @unchecked Sendable {
  var value = false
}

private func wait(for body: @escaping @Sendable () async throws -> Bool) -> Int32 {
  let outcome = Outcome()
  let done = DispatchSemaphore(value: 0)
  Task.detached {
    outcome.value = (try? await body()) ?? false
    done.signal()
  }
  return done.wait(timeout: .now() + 20) == .success ? check(outcome.value) : 2
}

actor Counter {
  private(set) var total = 0

  func add(_ number: Int) {
    total += number
  }
}

enum Local {
  @TaskLocal static var id = 0
}

@_cdecl("swift_tasks")
public func tasks() -> Int32 {
  wait {
    async let three = Task { 3 }.value
    async let four = Task(priority: .high) { await Task.yield(); return 4 }.value
    let product = await three * four
    let id = await Local.$id.withValue(9) { await Task { Local.id }.value }
    return product == 12 && id == 9 && Local.id == 0
  }
}

@_cdecl("swift_task_groups")
public func taskGroups() -> Int32 {
  wait {
    let counter = Counter()
    await withTaskGroup(of: Int.self) { group in
      for number in 1...50 {
        group.addTask { number }
      }
      for await number in group {
        await counter.add(number)
      }
    }
    do {
      try await withThrowingTaskGroup(of: Void.self) { group in
        group.addTask { throw Fault.bad(1) }
        try await group.waitForAll()
      }
      return false
    } catch Fault.bad {
      return await counter.total == 1275
    }
  }
}

@_cdecl("swift_task_sleep")
public func taskSleep() -> Int32 {
  wait {
    let start = Date()
    try await Task.sleep(nanoseconds: 50_000_000)
    let slept = Date().timeIntervalSince(start) >= 0.049
    let canceled = Task { () -> Bool in
      do {
        try await Task.sleep(nanoseconds: 60_000_000_000)
        return false
      } catch {
        return Task.isCancelled
      }
    }
    canceled.cancel()
    let wasCanceled = await canceled.value
    return slept && wasCanceled
  }
}

@_cdecl("swift_continuations")
public func continuations() -> Int32 {
  wait {
    let number = await withCheckedContinuation { continuation in
      DispatchQueue.global().async { continuation.resume(returning: 7) }
    }
    let stream = AsyncStream<Int> { continuation in
      (0..<5).forEach { continuation.yield($0) }
      continuation.finish()
    }
    let sum = await stream.reduce(0, +)
    return number == 7 && sum == 10
  }
}

@_cdecl("swift_main_actor")
public func mainActor() -> Int32 {
  let outcome = Outcome()
  Task { @MainActor in
    outcome.value = pthread_main_np() == 1
    CFRunLoopStop(CFRunLoopGetMain())
  }
  CFRunLoopRunInMode(.defaultMode, 20, false)
  return check(outcome.value)
}
