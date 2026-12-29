import Foundation

struct Item: Codable {
    var id: Int
    var name: String?
}

protocol Shape {
    func area() -> Double
}

struct Square: Shape {
    let side: Double

    func area() -> Double {
        side * side
    }
}

actor Counter {
    var value = 0

    func add(_ number: Int) {
        value += number
    }
}

enum Failure: Error {
    case bad(Int)
}

@main
struct Main {
    static func main() async throws {
        print("arguments", CommandLine.arguments.dropFirst())
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let data = try encoder.encode([Item(id: 1, name: "a"), Item(id: 2, name: nil)])
        print("json", String(decoding: data, as: UTF8.self), try JSONDecoder().decode([Item].self, from: data).count)
        let shapes: [any Shape] = [Square(side: 2), Square(side: 3)]
        print("area", shapes.map { $0.area() }.reduce(0, +))
        do {
            throw Failure.bad(3)
        } catch {
            print("caught", error)
        }

        let counter = Counter()
        await withTaskGroup(of: Void.self) { group in
            for i in 1...20 {
                group.addTask { await counter.add(i) }
            }
        }
        print("actor", await counter.value)
        try await Task.sleep(nanoseconds: 10_000_000)

        if let match = "key=value".firstMatch(of: /(\w+)=(\w+)/) {
            print("regex", match.1, match.2)
        }
        print("url", URL(string: "https://example.com/a?b=c")!.query ?? "")
        print("date", Date(timeIntervalSince1970: 0).ISO8601Format())
        print("measurement", Measurement(value: 1, unit: UnitLength.kilometers).converted(to: .meters))
        print("sorted", ["b", "a", "ä", "Z"].sorted { $0.localizedStandardCompare($1) == .orderedAscending })
    }
}
