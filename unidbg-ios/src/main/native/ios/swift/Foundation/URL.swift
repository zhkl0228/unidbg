import Foundation
internal import _FoundationICU

// What iOS 16 and 17 added to URL and URLComponents.

@available(iOS 8.0, *) @_originallyDefinedIn(module: "Foundation", iOS 8.0)
extension URL {
    public enum DirectoryHint: Sendable {
        case isDirectory
        case notDirectory
        case checkFileSystem
        case inferFromPath
    }

    public init(filePath path: String, directoryHint: URL.DirectoryHint = .inferFromPath, relativeTo base: URL? = nil) {
        let path = path.isEmpty ? "./" : path
        switch directoryHint {
        case .isDirectory:
            self.init(fileURLWithPath: path, isDirectory: true, relativeTo: base)
        case .notDirectory:
            self.init(fileURLWithPath: path, isDirectory: false, relativeTo: base)
        case .checkFileSystem:
            self.init(fileURLWithPath: path, relativeTo: base)
        case .inferFromPath:
            self.init(fileURLWithPath: path, isDirectory: path.hasSuffix("/"), relativeTo: base)
        }
    }

    public init?(string: __shared String, encodingInvalidCharacters: Bool) {
        guard !string.isEmpty, let valid = valid(string, encodingInvalidCharacters: encodingInvalidCharacters) else {
            return nil
        }
        self.init(string: valid)
    }

    public init(for directory: FileManager.SearchPathDirectory, in domain: FileManager.SearchPathDomainMask, appropriateFor url: URL? = nil,
                create shouldCreate: Bool = false) throws {
        self = try FileManager.default.url(for: directory, in: domain, appropriateFor: url, create: shouldCreate)
    }

    public func appending<S: StringProtocol>(path: S, directoryHint: URL.DirectoryHint = .inferFromPath) -> URL {
        appending(String(path), allowed: .ofPath, directoryHint)
    }

    public mutating func append<S: StringProtocol>(path: S, directoryHint: URL.DirectoryHint = .inferFromPath) {
        self = appending(path: path, directoryHint: directoryHint)
    }

    /// A slash of the component is not one of the path, except in the URL of a file, whose name cannot have one.
    public func appending<S: StringProtocol>(component: S, directoryHint: URL.DirectoryHint = .inferFromPath) -> URL {
        appending(String(component), allowed: isFileURL ? .ofPath : CharacterSet.ofPath.subtracting(CharacterSet(charactersIn: "/")), directoryHint)
    }

    public mutating func append<S: StringProtocol>(component: S, directoryHint: URL.DirectoryHint = .inferFromPath) {
        self = appending(component: component, directoryHint: directoryHint)
    }

    public func appending<S: StringProtocol>(components: S..., directoryHint: URL.DirectoryHint = .inferFromPath) -> URL {
        appending(all: components, directoryHint)
    }

    public mutating func append<S: StringProtocol>(components: S..., directoryHint: URL.DirectoryHint = .inferFromPath) {
        self = appending(all: components, directoryHint)
    }

    public func appending(queryItems: [URLQueryItem]) -> URL {
        var components = URLComponents(url: self, resolvingAgainstBaseURL: true)!
        components.queryItems = (components.queryItems ?? []) + queryItems
        return components.url!
    }

    public mutating func append(queryItems: [URLQueryItem]) {
        self = appending(queryItems: queryItems)
    }

    public func user(percentEncoded: Bool = true) -> String? {
        decoded(resolved.percentEncodedUser, percentEncoded)
    }

    public func password(percentEncoded: Bool = true) -> String? {
        decoded(resolved.percentEncodedPassword, percentEncoded)
    }

    public func host(percentEncoded: Bool = true) -> String? {
        guard let host = resolved.percentEncodedHost, !host.isEmpty else {
            return nil
        }
        let address = host.hasPrefix("[") && host.hasSuffix("]")
        return decoded(address ? String(host.dropFirst().dropLast()) : host, percentEncoded)
    }

    public func path(percentEncoded: Bool = true) -> String {
        decoded(resolved.percentEncodedPath, percentEncoded) ?? ""
    }

    public func query(percentEncoded: Bool = true) -> String? {
        decoded(resolved.percentEncodedQuery, percentEncoded)
    }

    public func fragment(percentEncoded: Bool = true) -> String? {
        decoded(resolved.percentEncodedFragment, percentEncoded)
    }

    public static func currentDirectory() -> URL {
        URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
    }

    public static func homeDirectory(forUser user: String) -> URL? {
        NSHomeDirectoryForUser(user).map { URL(fileURLWithPath: $0, isDirectory: true) }
    }

    public static var homeDirectory: URL { URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true) }
    public static var temporaryDirectory: URL { URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true) }
    public static var trashDirectory: URL { homeDirectory.appendingPathComponent(".Trash", isDirectory: true) }
    public static var applicationDirectory: URL { directory(.applicationDirectory, .localDomainMask) }
    public static var userDirectory: URL { directory(.userDirectory, .localDomainMask) }
    public static var libraryDirectory: URL { directory(.libraryDirectory) }
    public static var cachesDirectory: URL { directory(.cachesDirectory) }
    public static var documentsDirectory: URL { directory(.documentDirectory) }
    public static var desktopDirectory: URL { directory(.desktopDirectory) }
    public static var applicationSupportDirectory: URL { directory(.applicationSupportDirectory) }
    public static var downloadsDirectory: URL { directory(.downloadsDirectory) }
    public static var moviesDirectory: URL { directory(.moviesDirectory) }
    public static var musicDirectory: URL { directory(.musicDirectory) }
    public static var picturesDirectory: URL { directory(.picturesDirectory) }
    public static var sharedPublicDirectory: URL { directory(.sharedPublicDirectory) }
}

@available(iOS 8.0, *) @_originallyDefinedIn(module: "Foundation", iOS 8.0)
extension URLComponents {
    public init?(string: __shared String, encodingInvalidCharacters: Bool) {
        guard let valid = valid(string, encodingInvalidCharacters: encodingInvalidCharacters) else {
            return nil
        }
        self.init(string: valid)
    }
}

extension URL {
    private static func directory(_ directory: FileManager.SearchPathDirectory, _ domain: FileManager.SearchPathDomainMask = .userDomainMask) -> URL {
        FileManager.default.urls(for: directory, in: domain)[0]
    }

    private var resolved: URLComponents {
        URLComponents(url: self, resolvingAgainstBaseURL: true)!
    }

    private func decoded(_ component: String?, _ percentEncoded: Bool) -> String? {
        percentEncoded ? component : component?.removingPercentEncoding
    }

    private func appending<S: StringProtocol>(all components: [S], _ directoryHint: URL.DirectoryHint) -> URL {
        guard let last = components.last else {
            return self
        }
        return components.dropLast().reduce(self) { $0.appending(component: $1, directoryHint: .isDirectory) }.appending(component: last, directoryHint: directoryHint)
    }

    private func appending(_ name: String, allowed: CharacterSet, _ directoryHint: URL.DirectoryHint) -> URL {
        // The name of a file is kept decomposed.
        let name = (isFileURL ? name.decomposedStringWithCanonicalMapping : name).addingPercentEncoding(withAllowedCharacters: allowed)!
        var components = URLComponents(url: self, resolvingAgainstBaseURL: false)!
        var path = components.percentEncodedPath
        if path.isEmpty && components.percentEncodedHost == nil && components.scheme == nil {
            path = "."
        }
        if path.hasSuffix("/") {
            path.removeLast()
        }
        path += name.hasPrefix("/") ? name : "/" + name
        if directoryHint == .isDirectory && !path.hasSuffix("/") {
            path += "/"
        } else if directoryHint == .checkFileSystem && isFileURL && !path.hasSuffix("/") {
            components.percentEncodedPath = path
            var isDirectory: ObjCBool = false
            if FileManager.default.fileExists(atPath: components.url(relativeTo: baseURL)!.path, isDirectory: &isDirectory) && isDirectory.boolValue {
                path += "/"
            }
        }
        components.percentEncodedPath = path
        return components.url(relativeTo: baseURL)!
    }
}

/// - Returns: the string if it is a valid URL, else that with what is invalid in one of its parts encoded, for which the part must not have
///   anything encoded yet: a percent sign becomes another one
private func valid(_ string: String, encodingInvalidCharacters: Bool) -> String? {
    var rest = Substring(string)
    var isValid = true

    func encoded(_ part: Substring, _ allowed: CharacterSet) -> String {
        if isValidPart(part, allowed) {
            return String(part)
        }
        isValid = false
        return part.addingPercentEncoding(withAllowedCharacters: allowed)!
    }

    func cut(after separator: Character) -> Substring? {
        guard let index = rest.firstIndex(of: separator) else {
            return nil
        }
        defer { rest = rest[..<index] }
        return rest[rest.index(after: index)...]
    }

    let fragment = cut(after: "#").map { "#" + encoded($0, .urlFragmentAllowed) } ?? ""
    let query = cut(after: "?").map { "?" + encoded($0, .urlQueryAllowed) } ?? ""
    var start = ""
    if let colon = rest.firstIndex(of: ":"), isScheme(rest[..<colon]) {
        start = String(rest[...colon])
        rest = rest[rest.index(after: colon)...]
    }
    if rest.hasPrefix("//") {
        rest = rest.dropFirst(2)
        let end = rest.firstIndex(of: "/") ?? rest.endIndex
        guard let authority = validAuthority(rest[..<end], encoded) else {
            return nil
        }
        if authority != rest[..<end] {
            isValid = false
        }
        start += "//" + authority
        rest = rest[end...]
    }
    let result = start + encoded(rest, .ofPath) + query + fragment
    return isValid || encodingInvalidCharacters ? result : nil
}

private func isValidPart(_ part: Substring, _ allowed: CharacterSet) -> Bool {
    var digits = 0 // still to come of an encoded character
    for scalar in part.unicodeScalars {
        if digits > 0 {
            guard scalar.isASCII && scalar.properties.isASCIIHexDigit else {
                return false
            }
            digits -= 1
        } else if scalar == "%" {
            digits = 2
        } else if !allowed.contains(scalar) {
            return false
        }
    }
    return digits == 0
}

private func isScheme(_ part: Substring) -> Bool {
    guard let first = part.utf8.first, (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(first | 0x20) else {
        return false
    }
    return part.unicodeScalars.allSatisfy { $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || $0 == "+" || $0 == "-" || $0 == ".") }
}

private func validAuthority(_ authority: Substring, _ encoded: (Substring, CharacterSet) -> String) -> String? {
    var result = ""
    var host = authority
    if let at = host.lastIndex(of: "@") {
        let user = host[..<at].split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        result = encoded(user[0], .urlUserAllowed) + (user.count > 1 ? ":" + encoded(user[1], .urlPasswordAllowed) : "") + "@"
        host = host[host.index(after: at)...]
    }
    var port = Substring()
    if let colon = host.lastIndex(of: ":"), host[colon...].dropFirst().allSatisfy({ ("0"..."9").contains($0) }) {
        port = host[colon...]
        host = host[..<colon]
    }
    if host.hasPrefix("[") && host.hasSuffix("]") {
        return result + host + port
    }
    guard isValidPart(host, .urlHostAllowed) && !host.contains(":") else {
        return asciiDomain(String(host)).map { result + $0 + port }
    }
    return result + host + port
}

/// - Returns: the name as it is asked for in the domain name system, nil if it cannot be one
private func asciiDomain(_ name: String) -> String? {
    var status = U_ZERO_ERROR
    // checks bidirectional text and joiners, and looks a name up as newer browsers do, without the mapping of the transition from IDNA 2003
    let idna = uidna_openUTS46(0x4 | 0x8 | 0x10 | 0x20, &status)
    defer { uidna_close(idna) }
    var info = UIDNAInfo()
    info.size = Int16(MemoryLayout<UIDNAInfo>.size)
    var buffer = [CChar](repeating: 0, count: 256)
    let length = uidna_nameToASCII_UTF8(idna, name, -1, &buffer, Int32(buffer.count), &info, &status)
    guard status == U_ZERO_ERROR && info.errors == 0 && length > 0 else {
        return nil
    }
    let ascii = String(cString: buffer)
    return isValidPart(Substring(ascii), .urlHostAllowed) ? ascii : nil
}

extension CharacterSet {
    fileprivate static let ofPath = urlPathAllowed.union(CharacterSet(charactersIn: ";")) // which iOS 7.1 leaves out
}
