// What newer systems added to the QuartzCore overlay

@available(iOS 8.0, *)
extension CAFrameRateRange: Equatable {

  public init(minimum: Float, maximum: Float, preferred: Float? = nil) {
    self.init(minimum: minimum, maximum: maximum, __preferred: preferred ?? 0)
  }

  public var preferred: Float? {
    get { __preferred == 0 ? nil : __preferred }
    set { __preferred = newValue ?? 0 }
  }

  public static func == (left: CAFrameRateRange, right: CAFrameRateRange) -> Bool {
    left.minimum == right.minimum && left.maximum == right.maximum && left.__preferred == right.__preferred
  }

}
