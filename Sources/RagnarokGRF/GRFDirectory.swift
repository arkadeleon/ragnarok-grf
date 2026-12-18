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

    /// Builds a directory tree from flat archive entries.
    ///
    /// Pass `GRFArchive.entries`, which are already deduplicated by case-insensitive path.
    public init(entries: [GRFEntry]) {
        var builder = DirectoryTreeBuilder()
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

    private var nodesByKey: [String : Node] = [:]
    private var lastParentPath: Substring?
    private var lastParentNode: Node?

    init() {
        nodesByKey.reserveCapacity(1024)
    }

    mutating func insert(_ entry: GRFEntry) {
        let entryPath = entry.path.string
        let parentPath: Substring
        if let slashIndex = entryPath.utf8.lastIndex(of: UInt8(ascii: "\\")) {
            parentPath = entryPath[..<slashIndex]
        } else {
            parentPath = entryPath[entryPath.startIndex..<entryPath.startIndex]
        }

        if let lastParentPath, let lastParentNode, parentPath == lastParentPath {
            lastParentNode.entries.append(entry)
            return
        }

        let parentKey = String(parentPath).uppercaseGRFKey
        let parentNode = node(for: parentPath, key: parentKey)
        parentNode.entries.append(entry)
        lastParentPath = parentPath
        lastParentNode = parentNode
    }

    private mutating func node(for path: Substring, key: String) -> Node {
        if let existing = nodesByKey[key] {
            return existing
        }

        let created = Node(path: GRFPath(normalized: String(path)))
        nodesByKey[key] = created

        if !path.isEmpty {
            let parentPath: Substring
            let parentKey: String
            if let slashIndex = path.utf8.lastIndex(of: UInt8(ascii: "\\")) {
                parentPath = path[..<slashIndex]
            } else {
                parentPath = path[path.startIndex..<path.startIndex]
            }
            if let slashIndex = key.utf8.lastIndex(of: UInt8(ascii: "\\")) {
                parentKey = String(key[..<slashIndex])
            } else {
                parentKey = ""
            }
            let parentNode = node(for: parentPath, key: parentKey)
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
