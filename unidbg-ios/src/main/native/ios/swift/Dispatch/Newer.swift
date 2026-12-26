// What the overlay of libdispatch has since its sources were last open, with Swift 5.4

@_implementationOnly import _SwiftDispatchOverlayShims
import _Concurrency
@preconcurrency import os_workgroup

extension DispatchQueue {

  public func asyncAndWait(execute workItem: DispatchWorkItem) {
    _swift_dispatch_async_and_wait(self, workItem._block)
  }

  public func asyncAndWait<T>(execute work: () throws -> T) rethrows -> T {
    return try asyncAndWait(flags: [], execute: work)
  }

  public func asyncAndWait<T>(flags: DispatchWorkItemFlags, execute work: () throws -> T) rethrows -> T {
    return try withoutActuallyEscaping(work) { work in
      var result: Result<T, Error>?
      let block = { result = Result(catching: work) }
      if flags.isEmpty {
        _swift_dispatch_async_and_wait(self, block)
      } else if flags == .barrier {
        _swift_dispatch_barrier_async_and_wait(self, block)
      } else {
        asyncAndWait(execute: DispatchWorkItem(flags: flags, noescapeBlock: block))
      }
      return try result!._get()
    }
  }

  public func asyncUnsafe(group: DispatchGroup? = nil, qos: DispatchQoS = .unspecified, flags: DispatchWorkItemFlags = [],
      execute work: @escaping @convention(block) () -> Void) {
    async(group: group, qos: qos, flags: flags, execute: work)
  }

  public func asyncAfterUnsafe(deadline: DispatchTime, qos: DispatchQoS = .unspecified, flags: DispatchWorkItemFlags = [],
      execute work: @escaping @convention(block) () -> Void) {
    asyncAfter(deadline: deadline, qos: qos, flags: flags, execute: work)
  }

  public func asyncAfterUnsafe(wallDeadline: DispatchWallTime, qos: DispatchQoS = .unspecified, flags: DispatchWorkItemFlags = [],
      execute work: @escaping @convention(block) () -> Void) {
    asyncAfter(wallDeadline: wallDeadline, qos: qos, flags: flags, execute: work)
  }

}

extension Result {
  // Lets the function that calls it be one that rethrows
  fileprivate func _get() throws -> Success {
    return try get()
  }
}

@_silgen_name("swift_task_enqueueOnDispatchQueue")
private func enqueue(_ job: UnownedJob, on queue: DispatchQueue)

extension _DispatchSerialExecutorQueue: SerialExecutor {

  public func enqueue(_ job: consuming ExecutorJob) {
    Dispatch.enqueue(UnownedJob(job), on: self)
  }

  public func asUnownedSerialExecutor() -> UnownedSerialExecutor {
    return UnownedSerialExecutor(complexEquality: self)
  }

  @_alwaysEmitIntoClient public func checkIsolated() {
    dispatchPrecondition(condition: .onQueue(self))
  }

  // Nobody knows, so that checkIsolated() is asked
  public func isIsolatingCurrentContext() -> Bool? {
    return nil
  }

}

extension DispatchQueue: TaskExecutor {

  public func enqueue(_ job: UnownedJob) {
    _swift_dispatch_async(self) {
      job.runSynchronously(on: self.asUnownedTaskExecutor())
    }
  }

  public func asUnownedTaskExecutor() -> UnownedTaskExecutor {
    return UnownedTaskExecutor(ordinary: self)
  }

}

private func makeAttributes(inactive: Bool, concurrent: Bool, qos: DispatchQoS, frequency: DispatchQueue.AutoreleaseFrequency) -> __OS_dispatch_queue_attr? {
  var attributes: DispatchQueue.Attributes = concurrent ? .concurrent : []
  if inactive {
    attributes.insert(.initiallyInactive)
  }
  let attr = frequency._attr(attr: attributes._attr())
  return qos == .unspecified ? attr : __dispatch_queue_attr_make_with_qos_class(attr, qos.qosClass.rawValue, Int32(qos.relativePriority))
}

extension DispatchSerialQueue {

  public struct Attributes: OptionSet, Sendable {
    public let rawValue: UInt64

    public init(rawValue: UInt64) {
      self.rawValue = rawValue
    }

    public static let initiallyInactive = Attributes(rawValue: 1 << 2)
  }

  public convenience init(label: String, qos: DispatchQoS = .unspecified, attributes: Attributes = [],
      autoreleaseFrequency: DispatchQueue.AutoreleaseFrequency = .workItem, target: DispatchQueue? = nil) {
    self.init(__label: label, attr: makeAttributes(inactive: attributes.contains(.initiallyInactive), concurrent: false, qos: qos, frequency: autoreleaseFrequency), queue: target)
  }

}

extension DispatchConcurrentQueue {

  public struct Attributes: OptionSet, Sendable {
    public let rawValue: UInt64

    public init(rawValue: UInt64) {
      self.rawValue = rawValue
    }

    public static let initiallyInactive = Attributes(rawValue: 1 << 2)
  }

  public convenience init(label: String, qos: DispatchQoS = .unspecified, attributes: Attributes = [],
      autoreleaseFrequency: DispatchQueue.AutoreleaseFrequency = .workItem, target: DispatchQueue? = nil) {
    self.init(__label: label, attr: makeAttributes(inactive: attributes.contains(.initiallyInactive), concurrent: true, qos: qos, frequency: autoreleaseFrequency), queue: target)
  }

}

extension DispatchWorkloop {

  public struct Attributes: OptionSet, Sendable {
    public let rawValue: UInt64

    public init(rawValue: UInt64) {
      self.rawValue = rawValue
    }
  }

  public convenience init(label: String, attributes: Attributes = [], autoreleaseFrequency: DispatchQueue.AutoreleaseFrequency = .workItem,
      osWorkgroup: WorkGroup? = nil) {
    self.init(__label: label)
    __dispatch_workloop_set_autorelease_frequency(self, autoreleaseFrequency._rawValue)
    if let osWorkgroup = osWorkgroup {
      __dispatch_workloop_set_os_workgroup(self, osWorkgroup)
    }
    activate()
  }

}
