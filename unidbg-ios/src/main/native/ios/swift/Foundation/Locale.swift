import Foundation
internal import _FoundationICU

// What iOS 16 added to Locale besides the types in the sources of swift-foundation, after which this is made.

@available(iOS 8.0, *) @_originallyDefinedIn(module: "Foundation", iOS 8.0)
extension Locale {
    public enum IdentifierType: Sendable {
        case icu
        case bcp47
        case cldr
    }

    public init(components: Locale.Components) {
        self.init(identifier: components.icuIdentifier)
    }

    public init(languageComponents: Locale.Language.Components) {
        self.init(identifier: languageComponents.identifier)
    }

    public init(languageCode: Locale.LanguageCode? = nil, script: Locale.Script? = nil, languageRegion: Locale.Region? = nil) {
        self.init(components: Locale.Components(languageCode: languageCode, script: script, languageRegion: languageRegion))
    }

    public static func identifier(_ type: Locale.IdentifierType, from string: String) -> String {
        Locale(identifier: string).identifier(type)
    }

    public func identifier(_ type: Locale.IdentifierType) -> String {
        if type == .icu {
            return _withFixedCharBuffer { buffer, size, status in
                uloc_canonicalize(identifier, buffer, size, &status)
            } ?? identifier
        }
        let tag = _withFixedCharBuffer { buffer, size, status in
            uloc_toLanguageTag(identifier, buffer, size, UBool.false, &status)
        } ?? identifier
        return type == .bcp47 ? tag : tag == "und" ? "root" : tag.replacingOccurrences(of: "-", with: "_")
    }

    public var language: Locale.Language {
        Locale.Language(identifier: identifier)
    }

    public var region: Locale.Region? {
        // It is a subdivision: that of the whole region ends with "zzzz".
        if let subdivision = value(Locale.Region.legacyKeywordKey), subdivision.count > 2 {
            return Locale.Region(subdivision.prefix(2).uppercased())
        }
        return language.region
    }

    public var subdivision: Locale.Subdivision? {
        value(Locale.Subdivision.legacyKeywordKey).map { Locale.Subdivision($0) }
    }

    public var variant: Locale.Variant? {
        _withFixedCharBuffer { buffer, size, status in
            uloc_getVariant(identifier, buffer, size, &status)
        }.map { Locale.Variant($0) }
    }

    public var timeZone: TimeZone? {
        value(TimeZone.legacyKeywordKey).flatMap { TimeZone(identifier: $0) }
    }

    public var collation: Locale.Collation {
        value(Locale.Collation.legacyKeywordKey).map { Locale.Collation($0) } ?? .standard
    }

    public var currency: Locale.Currency? {
        currencyCode.map { Locale.Currency($0) }
    }

    public var numberingSystem: Locale.NumberingSystem {
        Locale.NumberingSystem(localeIdentifier: identifier)
    }

    public var availableNumberingSystems: [Locale.NumberingSystem] {
        var systems: Set<Locale.NumberingSystem> = [.latn, numberingSystem]
        for kind in ["default", "native", "traditional", "finance"] {
            var components = Locale.Components(identifier: identifier)
            components.numberingSystem = Locale.NumberingSystem(kind)
            systems.insert(Locale.NumberingSystem(localeIdentifier: components.icuIdentifier))
        }
        return Array(systems)
    }

    public var firstDayOfWeek: Locale.Weekday {
        if let day = value(Locale.Weekday.legacyKeywordKey).flatMap({ Locale.Weekday(rawValue: $0) }) {
            return day
        }
        var status = U_ZERO_ERROR
        let calendar = ucal_open(nil, 0, identifier, UCAL_DEFAULT, &status)
        defer { ucal_close(calendar) }
        return Locale.Weekday(ucal_getAttribute(calendar, UCAL_FIRST_DAY_OF_WEEK))!
    }

    public var hourCycle: Locale.HourCycle {
        if let cycle = value(Locale.HourCycle.legacyKeywordKey).flatMap({ Locale.HourCycle(rawValue: $0) }) {
            return cycle
        }
        for symbol in DateFormatter.dateFormat(fromTemplate: "j", options: 0, locale: self) ?? "" {
            switch symbol {
            case "K":
                return .zeroToEleven
            case "h":
                return .oneToTwelve
            case "H":
                return .zeroToTwentyThree
            case "k":
                return .oneToTwentyFour
            default:
                continue
            }
        }
        return .zeroToTwentyThree
    }

    public var measurementSystem: Locale.MeasurementSystem {
        if let system = value(Locale.MeasurementSystem.legacyKeywordKey) {
            return system == "imperial" ? .uk : Locale.MeasurementSystem(system)
        }
        switch (region ?? Locale.Language(identifier: language.maximalIdentifier).region)?.identifier { // ICU 51 does not know the British one
        case "US", "LR":
            return .us
        case "GB", "MM":
            return .uk
        default:
            return .metric
        }
    }
}

extension Locale {
    private func value(_ key: ICULegacyKey) -> String? {
        Locale.keywordValue(identifier: identifier, key: key)
    }

    static func keywordValue(identifier: String, key: ICULegacyKey) -> String? {
        _withFixedCharBuffer { buffer, size, status in
            uloc_getKeywordValue(identifier, key.key, buffer, size, &status)
        }
    }

    static func legacyKey(forKey key: String) -> ICULegacyKey? {
        ICULegacyKey(["ca": "calendar", "co": "collation", "cu": "currency", "hc": "hours", "ms": "measure", "nu": "numbers", "tz": "timezone"][key] ?? key)
    }
}

extension TimeZone {
    static let legacyKeywordKey = ICULegacyKey("timezone")
}

extension Calendar.Identifier {
    static let legacyKeywordKey = ICULegacyKey("calendar")

    fileprivate static let identifiers: [(Calendar.Identifier, String)] = [
        (.gregorian, "gregorian"), (.buddhist, "buddhist"), (.chinese, "chinese"), (.coptic, "coptic"), (.ethiopicAmeteMihret, "ethiopic"),
        (.ethiopicAmeteAlem, "ethioaa"), (.hebrew, "hebrew"), (.iso8601, "iso8601"), (.indian, "indian"), (.islamic, "islamic"),
        (.islamicCivil, "islamic-civil"), (.japanese, "japanese"), (.persian, "persian"), (.republicOfChina, "roc"),
        (.islamicTabular, "islamic-tbla"), (.islamicUmmAlQura, "islamic-umalqura"),
    ]

    init?(identifierString id: String) {
        guard let identifier = Calendar.Identifier.identifiers.first(where: { $0.1 == id })?.0 else {
            return nil
        }
        self = identifier
    }

    var cldrIdentifier: String {
        Calendar.Identifier.identifiers.first { $0.0 == self }!.1
    }
}

/// Codes an identifier as newer systems do. The compiler does not take a conformance of `Calendar.Identifier` itself, as that of the SDK
/// has one. A value of this type looks the same in memory, so `build.sh` gives the conformances of this one the names of the others.
public struct _CodedCalendarIdentifier: Codable {
    let identifier: Calendar.Identifier

    /// The same cases in the order of `identifiers`: the compiler makes for them what it makes for the type in Foundation
    private enum Coded: CaseIterable, Codable {
        case gregorian, buddhist, chinese, coptic, ethiopicAmeteMihret, ethiopicAmeteAlem, hebrew, iso8601, indian, islamic, islamicCivil, japanese,
             persian, republicOfChina, islamicTabular, islamicUmmAlQura
    }

    public init(from decoder: any Decoder) throws {
        let coded = try Coded(from: decoder)
        identifier = Calendar.Identifier.identifiers[Coded.allCases.firstIndex(of: coded)!].0
    }

    public func encode(to encoder: any Encoder) throws {
        try Coded.allCases[Calendar.Identifier.identifiers.firstIndex { $0.0 == identifier }!].encode(to: encoder)
    }
}

extension UErrorCode {
    var isSuccess: Bool { rawValue <= U_ZERO_ERROR.rawValue }
}

extension UBool {
    static let `true` = UBool(1)
    static let `false` = UBool(0)
}

/// - Returns: what a function of ICU writes into the buffer, nil if that is nothing or it fails
func _withFixedCharBuffer(_ body: (UnsafeMutablePointer<CChar>, Int32, inout UErrorCode) -> Int32) -> String? {
    let size = ULOC_FULLNAME_CAPACITY + ULOC_KEYWORD_AND_VALUES_CAPACITY
    return withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(size) + 1) { buffer in
        var status = U_ZERO_ERROR
        let length = body(buffer.baseAddress!, size, &status)
        guard status.isSuccess && length > 0 else {
            return nil
        }
        buffer[Int(length)] = 0
        return String(cString: buffer.baseAddress!)
    }
}

func _withStringAsCString(_ input: String, _ body: (UnsafePointer<CChar>) -> UnsafePointer<CChar>?) -> String? {
    input.withCString { body($0).map { String(cString: $0) } }
}

enum ICU {
    /// The names of an enumeration, which is closed after them.
    struct Enumerator {
        let elements: [String]

        init(enumerator: OpaquePointer) {
            var names: [String] = []
            var status = U_ZERO_ERROR
            while let name = uenum_next(enumerator, nil, &status), status.isSuccess {
                names.append(String(cString: name))
            }
            uenum_close(enumerator)
            elements = names
        }
    }
}
