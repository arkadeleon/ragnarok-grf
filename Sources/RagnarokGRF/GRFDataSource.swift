//
//  GRFDataSource.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

protocol GRFDataSource: Sendable {
    var byteCount: UInt64 { get }
    func read(atOffset offset: UInt64, count: Int) throws -> [UInt8]
}

final class MappedFileDataSource: GRFDataSource, @unchecked Sendable {
    private let fileDescriptor: Int32
    private let mappedPointer: UnsafeRawPointer?
    private let mappedLength: Int

    let byteCount: UInt64

    init(url: URL) throws {
        guard url.isFileURL else {
            throw GRFError.invalidURL(url)
        }

        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else {
                return -1
            }
            return open(path, O_RDONLY)
        }

        guard fd >= 0 else {
            throw GRFError.invalidURL(url)
        }

        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 0 else {
            close(fd)
            throw GRFError.invalidURL(url)
        }

        self.fileDescriptor = fd
        self.byteCount = UInt64(st.st_size)

        if byteCount > 0, byteCount <= UInt64(Int.max) {
            let length = Int(byteCount)
            let mapped = mmap(nil, length, PROT_READ, MAP_PRIVATE, fd, 0)
            if mapped != MAP_FAILED, let mapped {
                self.mappedPointer = UnsafeRawPointer(mapped)
                self.mappedLength = length
            } else {
                self.mappedPointer = nil
                self.mappedLength = 0
            }
        } else {
            self.mappedPointer = nil
            self.mappedLength = 0
        }
    }

    deinit {
        if let mappedPointer {
            munmap(UnsafeMutableRawPointer(mutating: mappedPointer), mappedLength)
        }
        close(fileDescriptor)
    }

    func read(atOffset offset: UInt64, count: Int) throws -> [UInt8] {
        guard count >= 0, offset <= byteCount, UInt64(count) <= byteCount - offset else {
            throw GRFError.dataCorrupted(Data())
        }

        if count == 0 {
            return []
        }

        if let mappedPointer {
            let start = mappedPointer.advanced(by: Int(offset))
            return [UInt8](unsafeUninitializedCapacity: count) { buffer, initializedCount in
                memcpy(buffer.baseAddress!, start, count)
                initializedCount = count
            }
        }

        return try readWithPread(atOffset: offset, count: count)
    }

    private func readWithPread(atOffset offset: UInt64, count: Int) throws -> [UInt8] {
        var result = [UInt8](repeating: 0, count: count)
        var totalRead = 0

        try result.withUnsafeMutableBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else {
                return
            }

            while totalRead < count {
                let bytesRead = pread(
                    fileDescriptor,
                    base.advanced(by: totalRead),
                    count - totalRead,
                    off_t(offset) + off_t(totalRead)
                )

                if bytesRead > 0 {
                    totalRead += bytesRead
                } else if bytesRead < 0 && errno == EINTR {
                    continue
                } else {
                    throw GRFError.dataCorrupted(Data())
                }
            }
        }

        return result
    }
}

final class MemoryDataSource: GRFDataSource {
    private let data: Data

    var byteCount: UInt64 {
        UInt64(data.count)
    }

    init(data: Data) {
        self.data = data
    }

    func read(atOffset offset: UInt64, count: Int) throws -> [UInt8] {
        guard count >= 0, offset <= byteCount, UInt64(count) <= byteCount - offset else {
            throw GRFError.dataCorrupted(Data())
        }

        if count == 0 {
            return []
        }

        let startOffset = Int(offset)
        return data.withUnsafeBytes { rawBuffer in
            let source = rawBuffer.baseAddress!.advanced(by: startOffset)
            return [UInt8](unsafeUninitializedCapacity: count) { buffer, initializedCount in
                memcpy(buffer.baseAddress!, source, count)
                initializedCount = count
            }
        }
    }
}
