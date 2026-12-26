import Foundation

@available(iOS 8.0, *) @_originallyDefinedIn(module: "Foundation", iOS 8.0)
extension String {
    public init(_characters: AttributedString.CharacterView) {
        self = String(_characters[...])
    }
}

@available(iOS 8.0, *) @_originallyDefinedIn(module: "Foundation", iOS 8.0)
extension UUID: Comparable {
    public static func < (lhs: UUID, rhs: UUID) -> Bool {
        withUnsafeBytes(of: lhs.uuid) { left in
            withUnsafeBytes(of: rhs.uuid) { right in left.lexicographicallyPrecedes(right) }
        }
    }
}
