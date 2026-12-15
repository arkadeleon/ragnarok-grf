//
//  GRFError.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

import Foundation

public enum GRFError: Error, Sendable {
    case invalidURL(URL)
    case invalidHeader([UInt8])
    case invalidVersion(UInt32)
    case invalidEntryPath(String)
    case dataCorrupted(Data)
    case unsupportedCompression(UInt8)
    case unsupportedCipher(UInt16)
    case invalidEncryptedEntry(String)
    case missingEncryptionKey(UInt16)
}
