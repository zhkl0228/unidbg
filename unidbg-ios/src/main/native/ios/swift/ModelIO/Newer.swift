// What newer systems added to the ModelIO overlay

import Foundation
import simd

@available(iOS 8.0, *)
extension MDLAnimatedQuaternion {

  @nonobjc public func reset(floatQuaternionArray array: [simd_quatf], atTimes times: [TimeInterval]) {
    __reset(withFloatArray: array, atTimes: times, count: times.count)
  }

  @nonobjc public func reset(doubleQuaternionArray array: [simd_quatd], atTimes times: [TimeInterval]) {
    __reset(withDoubleArray: array, atTimes: times, count: times.count)
  }

  @nonobjc public var floatQuaternionArray: [simd_quatf] {
    [simd_quatf](unsafeUninitializedCapacity: timeSampleCount) { buffer, count in
      count = Int(__getFloatArray(buffer.baseAddress!, maxCount: timeSampleCount))
    }
  }

  @nonobjc public var doubleQuaternionArray: [simd_quatd] {
    [simd_quatd](unsafeUninitializedCapacity: timeSampleCount) { buffer, count in
      count = Int(__getDoubleArray(buffer.baseAddress!, maxCount: timeSampleCount))
    }
  }

}
