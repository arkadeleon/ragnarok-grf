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

        var entries = table.entries
        var entryIndicesByPath: [String : Int] = [:]
        entryIndicesByPath.reserveCapacity(entries.count)

        var writeIndex = 0
        for readIndex in entries.indices {
            let entry = entries[readIndex]
            let entryKey = entry.path.string.uppercaseGRFKey
            if let oldIndex = entryIndicesByPath.updateValue(writeIndex, forKey: entryKey) {
                entryIndicesByPath[entryKey] = oldIndex
                continue
            }
            if writeIndex != readIndex {
                entries[writeIndex] = entry
            }
            writeIndex += 1
        }
        if writeIndex < entries.count {
            entries.removeSubrange(writeIndex...)
        }

        self.url = url
        self.version = header.version
        self.entries = entries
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
