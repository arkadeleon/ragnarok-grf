//
//  GRFArchive.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2020/8/17.
//

import Foundation

public final class GRFArchive: Sendable {
    private struct DirectoryBucket: Sendable {
        let path: GRFPath
        let subdirectories: [GRFPath]
        let entryIndices: [Int]
    }

    public let url: URL?
    public let version: UInt32

    public var entryCount: Int {
        entries.count
    }

    private let dataSource: any GRFDataSource
    private let entries: [GRFEntry]
    private let keys: [UInt16 : [UInt8]]
    private let entriesByPath: [String : Int]
    private let directoryIndex: [String : DirectoryBucket]

    public convenience init(url: URL) throws {
        let source = try MappedFileDataSource(url: url)
        try self.init(url: url, dataSource: source)
    }

    public convenience init(data: Data) throws {
        let source = MemoryDataSource(data: data)
        try self.init(url: nil, dataSource: source)
    }

    private init(url: URL?, dataSource: any GRFDataSource) throws {
        let header = try GRFHeader(from: dataSource)
        let table = try GRFTable(from: dataSource, header: header)

        var entriesByPath: [String : Int] = [:]
        entriesByPath.reserveCapacity(table.entries.count)

        var builders: [String : DirectoryBuilder] = [:]
        builders.reserveCapacity(1024)

        var lastParentKey: String?
        var lastBuilder: DirectoryBuilder?

        for (index, entry) in table.entries.enumerated() {
            let entryKey = entry.path.string.uppercaseGRFKey
            if let existing = entriesByPath.updateValue(index, forKey: entryKey) {
                entriesByPath[entryKey] = existing
                continue
            }

            let parentSlice: Substring
            if let slashIndex = entryKey.lastIndex(of: "\\") {
                parentSlice = entryKey[..<slashIndex]
            } else {
                parentSlice = entryKey[entryKey.startIndex..<entryKey.startIndex]
            }

            if let cachedKey = lastParentKey, let cachedBuilder = lastBuilder, parentSlice == cachedKey[...] {
                cachedBuilder.entryIndices.append(index)
                continue
            }

            let parentKey = String(parentSlice)
            if let existing = builders[parentKey] {
                existing.entryIndices.append(index)
                lastParentKey = parentKey
                lastBuilder = existing
            } else {
                let parentPath = entry.path.parent
                let builder = DirectoryBuilder(path: parentPath)
                builder.entryIndices.append(index)
                builders[parentKey] = builder
                builders.registerAncestors(of: parentPath, key: parentKey)
                lastParentKey = parentKey
                lastBuilder = builder
            }
        }

        var directoryIndex: [String : DirectoryBucket] = [:]
        directoryIndex.reserveCapacity(builders.count)

        for (key, builder) in builders {
            if !builder.subdirectories.isSorted(by: { $0.string.utf8.lexicographicallyPrecedes($1.string.utf8) }) {
                builder.subdirectories.sort { $0.string.utf8.lexicographicallyPrecedes($1.string.utf8) }
            }
            if !builder.entryIndices.isSorted(by: {
                table.entries[$0].path.string.utf8.lexicographicallyPrecedes(table.entries[$1].path.string.utf8)
            }) {
                builder.entryIndices.sort {
                    table.entries[$0].path.string.utf8.lexicographicallyPrecedes(table.entries[$1].path.string.utf8)
                }
            }

            directoryIndex[key] = DirectoryBucket(
                path: builder.path,
                subdirectories: builder.subdirectories,
                entryIndices: builder.entryIndices
            )
        }

        self.url = url
        self.version = header.version
        self.dataSource = dataSource
        self.entries = table.entries
        self.keys = table.keys
        self.entriesByPath = entriesByPath
        self.directoryIndex = directoryIndex
    }

    public func directoryNode(at path: GRFPath) -> GRFNode? {
        guard let bucket = directoryIndex[path.string.uppercaseGRFKey] else {
            return nil
        }
        return GRFNode(path: bucket.path, isDirectory: true)
    }

    public func childCountOfDirectoryNode(at path: GRFPath) -> Int {
        guard let bucket = directoryIndex[path.string.uppercaseGRFKey] else {
            return 0
        }
        return bucket.subdirectories.count + bucket.entryIndices.count
    }

    public func childrenOfDirectoryNode(at path: GRFPath) -> [GRFNode] {
        guard let bucket = directoryIndex[path.string.uppercaseGRFKey] else {
            return []
        }

        var nodes: [GRFNode] = []
        nodes.reserveCapacity(bucket.subdirectories.count + bucket.entryIndices.count)

        for subdirectory in bucket.subdirectories {
            nodes.append(GRFNode(path: subdirectory, isDirectory: true))
        }
        for index in bucket.entryIndices {
            nodes.append(GRFNode(path: entries[index].path, isDirectory: false))
        }

        return nodes
    }

    public func entryNode(at path: GRFPath) -> GRFNode? {
        guard let index = entriesByPath[path.string.uppercaseGRFKey] else {
            return nil
        }
        return GRFNode(path: entries[index].path, isDirectory: false)
    }

    public func sizeOfEntryNode(at path: GRFPath) -> Int? {
        guard let index = entriesByPath[path.string.uppercaseGRFKey] else {
            return nil
        }
        return Int(entries[index].originalSize)
    }

    public func contentsOfEntryNode(at path: GRFPath) throws -> Data {
        guard let index = entriesByPath[path.string.uppercaseGRFKey] else {
            throw GRFError.invalidEntryPath(path.string)
        }
        return try entries[index].readData(from: dataSource, keys: keys)
    }
}

private final class DirectoryBuilder {
    let path: GRFPath
    var subdirectories: [GRFPath] = []
    var subdirectoryKeys: Set<String> = []
    var entryIndices: [Int] = []

    init(path: GRFPath) {
        self.path = path
    }
}

private extension [String : DirectoryBuilder] {
    mutating func registerAncestors(of directory: GRFPath, key: String) {
        var childPath = directory
        var childKey = key

        while !childPath.string.isEmpty {
            let parentPath = childPath.parent
            let parentKey: String
            if let slashIndex = childKey.lastIndex(of: "\\") {
                parentKey = String(childKey[..<slashIndex])
            } else {
                parentKey = ""
            }

            if let existing = self[parentKey] {
                if existing.subdirectoryKeys.insert(childKey).inserted {
                    existing.subdirectories.append(childPath)
                }
                break
            }

            let parentBuilder = DirectoryBuilder(path: parentPath)
            parentBuilder.subdirectoryKeys.insert(childKey)
            parentBuilder.subdirectories.append(childPath)
            self[parentKey] = parentBuilder

            childPath = parentPath
            childKey = parentKey
        }
    }
}

private extension Array {
    func isSorted(by areInIncreasingOrder: (Element, Element) -> Bool) -> Bool {
        guard count > 1 else {
            return true
        }
        for i in 1..<count {
            if areInIncreasingOrder(self[i], self[i - 1]) {
                return false
            }
        }
        return true
    }
}

private extension String {
    var uppercaseGRFKey: String {
        var hasLowercaseASCII = false
        for byte in utf8 {
            if byte >= 0xC0 && byte < 0xE0 {
                return uppercased()
            }
            if byte >= 0x61 && byte <= 0x7A {
                hasLowercaseASCII = true
            }
        }
        guard hasLowercaseASCII else {
            return self
        }
        var bytes = Array(utf8)
        for i in 0..<bytes.count {
            let b = bytes[i]
            if b >= 0x61 && b <= 0x7A {
                bytes[i] = b &- 32
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}
