//
//  GRFPath.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2025/2/28.
//

public struct GRFPath: Hashable, Sendable {

    /// Normalized path string separated by "\".
    public let string: String

    /// The parent directory path, or an empty path if this path is at the root.
    public var parent: GRFPath {
        if let index = string.lastIndex(of: "\\") {
            return GRFPath(normalized: String(string[..<index]))
        } else {
            return GRFPath(normalized: "")
        }
    }

    /// The path components.
    public var components: [String] {
        string.split(separator: "\\").map(String.init)
    }

    /// The last path component (including any extension).
    public var lastComponent: String {
        if let index = string.lastIndex(of: "\\") {
            return String(string[string.index(after: index)...])
        } else {
            return string
        }
    }

    /// The last path component without its extension.
    public var stem: String {
        let last = lastComponent
        if let dotIndex = last.lastIndex(of: ".") {
            return String(last[..<dotIndex])
        } else {
            return last
        }
    }

    /// The filename extension without the leading dot.
    public var `extension`: String {
        let last = lastComponent
        if let dotIndex = last.lastIndex(of: ".") {
            return String(last[last.index(after: dotIndex)...])
        } else {
            return ""
        }
    }

    /// Normalizes path separators (converting "/" to "\" and trimming leading/trailing separators).
    public init(string: String) {
        guard !string.isEmpty else {
            self.string = ""
            return
        }

        let utf8 = string.utf8
        let needsSlashReplace = utf8.contains(UInt8(ascii: "/"))
        let hasLeadingOrTrailingSeparator =
            utf8.first == UInt8(ascii: "\\") || utf8.first == UInt8(ascii: "/") ||
            utf8.last == UInt8(ascii: "\\") || utf8.last == UInt8(ascii: "/")

        if !needsSlashReplace && !hasLeadingOrTrailingSeparator {
            self.string = string
            return
        }

        var normalized = needsSlashReplace ? String(string.map { $0 == "/" ? "\\" : $0 }) : string
        while normalized.first == "\\" {
            normalized.removeFirst()
        }
        while normalized.last == "\\" {
            normalized.removeLast()
        }
        self.string = normalized
    }

    public init(components: [String]) {
        self.init(string: components.joined(separator: "\\"))
    }

    init(normalized: String) {
        self.string = normalized
    }

    /// Returns a path with its filename extension replaced.
    public func replacingExtension(_ newExtension: String) -> GRFPath {
        guard !string.isEmpty else {
            return self
        }
        let newLastComponent = newExtension.isEmpty ? stem : "\(stem).\(newExtension)"
        return replacingLastComponent(newLastComponent)
    }

    /// Returns a path with its last component replaced.
    public func replacingLastComponent(_ newLastComponent: String) -> GRFPath {
        var newComponents = components
        if newComponents.isEmpty {
            return GRFPath(string: newLastComponent)
        }
        newComponents.removeLast()
        newComponents.append(newLastComponent)
        return GRFPath(components: newComponents)
    }
}
