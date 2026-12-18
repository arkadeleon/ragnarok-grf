//
//  GRFArchive.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2020/8/17.
//

import Foundation

public final class GRFArchive: Sendable {
    public let url: URL?
    public let version: UInt32
    public let entries: [GRFEntry]

    private let dataSource: any GRFDataSource
    private let keys: [UInt16 : [UInt8]]
    private let entryIndicesByPath: [String : Int]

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

        var entryIndicesByPath: [String : Int] = [:]
        entryIndicesByPath.reserveCapacity(table.entries.count)

        for (index, entry) in table.entries.enumerated() {
            let entryKey = entry.path.string.uppercaseGRFKey
            if let oldIndex = entryIndicesByPath.updateValue(index, forKey: entryKey) {
                entryIndicesByPath[entryKey] = oldIndex
            }
        }

        self.url = url
        self.version = header.version
        self.entries = table.entries
        self.dataSource = dataSource
        self.keys = table.keys
        self.entryIndicesByPath = entryIndicesByPath
    }

    public func entry(at path: GRFPath) -> GRFEntry? {
        guard let index = entryIndicesByPath[path.string.uppercaseGRFKey] else {
            return nil
        }
        return entries[index]
    }

    public func contents(of entry: GRFEntry) throws -> Data {
        try entry.readData(from: dataSource, keys: keys)
    }

    public func contentsOfEntry(at path: GRFPath) throws -> Data {
        guard let entry = entry(at: path) else {
            throw GRFError.invalidEntryPath(path.string)
        }
        return try contents(of: entry)
    }
}

private extension String {
    var uppercaseGRFKey: String {
        var copy = self
        return copy.withUTF8 { buffer in
            guard let src = buffer.baseAddress else {
                return self
            }
            let count = buffer.count
            var hasLowercaseASCII = false
            var i = 0
            while i < count {
                let b = src[i]
                if b >= 0xC0 && b < 0xE0 {
                    return self.uppercased()
                }
                if b >= 0x61 && b <= 0x7A {
                    hasLowercaseASCII = true
                }
                i &+= 1
            }
            guard hasLowercaseASCII else {
                return self
            }
            return String(unsafeUninitializedCapacity: count) { dst in
                let out = dst.baseAddress!
                var j = 0
                while j < count {
                    let b = src[j]
                    out[j] = (b >= 0x61 && b <= 0x7A) ? (b &- 32) : b
                    j &+= 1
                }
                return count
            }
        }
    }
}
