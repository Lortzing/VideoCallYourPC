import Foundation

struct PhoneNote: Codable, Identifiable, Equatable {
    let id: UUID
    let text: String
    let date: Date
    var read: Bool
}

struct PhoneMailbox {
    let storage: any TrustedPeerStorage
    typealias Entries = [String: [PhoneNote]]
    private func load() throws -> Entries {
        guard let bytes = try storage.load() else { return [:] }
        return try PropertyListDecoder().decode(Entries.self, from: bytes)
    }
    func read(_ scope: String) throws -> [PhoneNote] {
        try storage.gate.withLock { try load()[scope] ?? [] }
    }
    func update(_ scope: String, id: UUID, text: String? = nil) throws -> [PhoneNote] {
        try storage.gate.withLock {
            var entries = try load()
            var list = entries[scope] ?? []
            if let index = list.firstIndex(where: { $0.id == id }) {
                if let text {
                    guard list[index].text == text else { throw ToolPacket.Fault.invalid }
                    return list
                }
                list[index].read = true
            } else if let text {
                guard !text.isEmpty, text.utf16.count <= 2000 else { throw ToolPacket.Fault.invalid }
                list.insert(PhoneNote(id: id, text: text, date: Date(), read: false), at: 0)
            }
            list = Array(list.prefix(100))
            repeat {
                entries[scope] = list
                let data = try PropertyListEncoder().encode(entries)
                if data.count <= 60 * 1024 {
                    try storage.save(data)
                    return list
                }
                list.removeLast()
            } while !list.isEmpty
            throw ToolPacket.Fault.invalid
        }
    }
    func retain(_ scopes: Set<String>) throws {
        try storage.gate.withLock {
            let entries = try load()
            let next = entries.filter { scopes.contains($0.key) }
            if entries.count != next.count { try storage.save(PropertyListEncoder().encode(next)) }
        }
    }
}
