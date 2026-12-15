//
//  GRFNode.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2025/5/29.
//

public struct GRFNode: Hashable, Sendable {
    public let path: GRFPath
    public let isDirectory: Bool

    public init(path: GRFPath, isDirectory: Bool) {
        self.path = path
        self.isDirectory = isDirectory
    }
}
