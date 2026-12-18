//
//  GRFDirectory.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/17.
//

public struct GRFDirectory: Hashable, Sendable {
    public let path: GRFPath
    public let subdirectories: [GRFDirectory]
    public let entries: [GRFEntry]

    init(path: GRFPath, subdirectories: [GRFDirectory], entries: [GRFEntry]) {
        self.path = path
        self.subdirectories = subdirectories
        self.entries = entries
    }

    public init(entries: [GRFEntry]) {
        var builder = DirectoryTreeBuilder(capacity: entries.count)
        for entry in entries {
            builder.insert(entry)
        }
        self = builder.build()
    }

    public func subdirectory(named name: String) -> GRFDirectory? {
        let nameKey = name.uppercaseGRFKey
        return subdirectories.first(where: { $0.path.lastComponent.uppercaseGRFKey == nameKey })
    }
}

private struct DirectoryTreeBuilder {
    private final class Node {
        let path: GRFPath
        var subdirectories: [Node] = []
        var entries: [GRFEntry] = []

        init(path: GRFPath) {
            self.path = path
        }

        func build() -> GRFDirectory {
            GRFDirectory(
                path: path,
                subdirectories: subdirectories.map { $0.build() },
                entries: entries
            )
        }
    }

    private var seenEntryKeys: Set<String> = []
    private var nodesByKey: [String : Node] = [:]
    private var lastParentKey: String?
    private var lastParentNode: Node?

    init(capacity: Int) {
        seenEntryKeys.reserveCapacity(capacity)
        nodesByKey.reserveCapacity(1024)
    }

    mutating func insert(_ entry: GRFEntry) {
        let entryKey = entry.path.string.uppercaseGRFKey
        guard seenEntryKeys.insert(entryKey).inserted else {
            return
        }

        let parentKey: Substring
        if let slashIndex = entryKey.utf8.lastIndex(of: UInt8(ascii: "\\")) {
            parentKey = entryKey[..<slashIndex]
        } else {
            parentKey = entryKey[entryKey.startIndex..<entryKey.startIndex]
        }

        if let lastParentKey, let lastParentNode, parentKey == lastParentKey[...] {
            lastParentNode.entries.append(entry)
            return
        }

        let key = String(parentKey)
        let node = node(for: entry.path.parent, key: key)
        node.entries.append(entry)
        lastParentKey = key
        lastParentNode = node
    }

    private mutating func node(for path: GRFPath, key: String) -> Node {
        if let existing = nodesByKey[key] {
            return existing
        }

        let created = Node(path: path)
        nodesByKey[key] = created

        if !path.string.isEmpty {
            let parentKey: String
            if let slashIndex = key.utf8.lastIndex(of: UInt8(ascii: "\\")) {
                parentKey = String(key[..<slashIndex])
            } else {
                parentKey = ""
            }
            let parentNode = node(for: path.parent, key: parentKey)
            parentNode.subdirectories.append(created)
        }

        return created
    }

    func build() -> GRFDirectory {
        if let rootNode = nodesByKey[""] {
            return rootNode.build()
        }
        return GRFDirectory(path: GRFPath(string: ""), subdirectories: [], entries: [])
    }
}
