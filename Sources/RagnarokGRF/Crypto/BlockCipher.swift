//
//  BlockCipher.swift
//  RagnarokGRF
//
//  Created by Leon Li on 2026/12/15.
//

protocol BlockEncryptor: Sendable {
    var blockSize: Int { get }
    func encryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>)
}

protocol BlockDecryptor: Sendable {
    var blockSize: Int { get }
    func decryptBlock(_ input: UnsafePointer<UInt8>, into output: UnsafeMutablePointer<UInt8>)
}

typealias BlockCipher = BlockEncryptor & BlockDecryptor

enum CipherMode {
    /// CBC encryption without padding (e.g., for IDEA 16-byte XOR mask generation).
    static func cbcEncrypt<C: BlockEncryptor>(_ input: [UInt8], cipher: C, iv: [UInt8]) -> [UInt8] {
        let blockSize = cipher.blockSize
        precondition(input.count % blockSize == 0 && iv.count == blockSize)

        var output = [UInt8](repeating: 0, count: input.count)
        var previous = iv
        var block = [UInt8](repeating: 0, count: blockSize)

        for position in stride(from: 0, to: input.count, by: blockSize) {
            for i in 0..<blockSize {
                block[i] = input[position + i] ^ previous[i]
            }
            block.withUnsafeBufferPointer { src in
                output.withUnsafeMutableBufferPointer { dst in
                    cipher.encryptBlock(src.baseAddress!, into: dst.baseAddress! + position)
                }
            }
            for i in 0..<blockSize {
                previous[i] = output[position + i]
            }
        }

        return output
    }

    /// CBC decryption in-place without padding.
    static func cbcDecrypt<C: BlockDecryptor>(
        _ data: inout [UInt8],
        offset: Int,
        length: Int,
        cipher: C,
        iv: [UInt8]
    ) throws {
        let blockSize = cipher.blockSize
        guard length >= 0, length % blockSize == 0, iv.count == blockSize, offset >= 0, offset + length <= data.count else {
            throw GRFError.invalidEncryptedEntry("Invalid CBC decryption block length.")
        }

        var previous = iv
        var encrypted = [UInt8](repeating: 0, count: blockSize)
        var decrypted = [UInt8](repeating: 0, count: blockSize)

        for position in stride(from: offset, to: offset + length, by: blockSize) {
            for i in 0..<blockSize {
                encrypted[i] = data[position + i]
            }
            encrypted.withUnsafeBufferPointer { src in
                decrypted.withUnsafeMutableBufferPointer { dst in
                    cipher.decryptBlock(src.baseAddress!, into: dst.baseAddress!)
                }
            }
            for i in 0..<blockSize {
                data[position + i] = decrypted[i] ^ previous[i]
                previous[i] = encrypted[i]
            }
        }
    }

    /// CBC decryption with strict PKCS#7 padding validation and removal.
    static func cbcDecryptUnpadded<C: BlockDecryptor>(_ input: [UInt8], cipher: C, iv: [UInt8]) throws -> [UInt8] {
        var buffer = input
        try cbcDecrypt(&buffer, offset: 0, length: buffer.count, cipher: cipher, iv: iv)
        return try unpadPKCS7(buffer, blockSize: cipher.blockSize)
    }

    /// Full-block CFB decryption in-place without padding.
    static func cfbDecrypt<C: BlockEncryptor>(
        _ data: inout [UInt8],
        offset: Int,
        length: Int,
        cipher: C,
        iv: [UInt8]
    ) throws {
        let blockSize = cipher.blockSize
        guard length >= 0, length % blockSize == 0, iv.count == blockSize, offset >= 0, offset + length <= data.count else {
            throw GRFError.invalidEncryptedEntry("Invalid CFB decryption block length.")
        }

        var previous = iv
        var keystream = [UInt8](repeating: 0, count: blockSize)

        for position in stride(from: offset, to: offset + length, by: blockSize) {
            previous.withUnsafeBufferPointer { src in
                keystream.withUnsafeMutableBufferPointer { dst in
                    cipher.encryptBlock(src.baseAddress!, into: dst.baseAddress!)
                }
            }
            for i in 0..<blockSize {
                let ciphertextByte = data[position + i]
                data[position + i] = ciphertextByte ^ keystream[i]
                previous[i] = ciphertextByte
            }
        }
    }

    /// Full-block CFB decryption with strict PKCS#7 padding validation and removal.
    static func cfbDecryptUnpadded<C: BlockEncryptor>(_ input: [UInt8], cipher: C, iv: [UInt8]) throws -> [UInt8] {
        var buffer = input
        try cfbDecrypt(&buffer, offset: 0, length: buffer.count, cipher: cipher, iv: iv)
        return try unpadPKCS7(buffer, blockSize: cipher.blockSize)
    }

    /// Full-block OFB encryption/decryption in-place without padding.
    static func ofbProcess<C: BlockEncryptor>(
        _ data: inout [UInt8],
        offset: Int,
        length: Int,
        cipher: C,
        iv: [UInt8]
    ) throws {
        let blockSize = cipher.blockSize
        guard length >= 0, length % blockSize == 0, iv.count == blockSize, offset >= 0, offset + length <= data.count else {
            throw GRFError.invalidEncryptedEntry("Invalid OFB block length.")
        }

        var register = iv
        var nextRegister = [UInt8](repeating: 0, count: blockSize)

        for position in stride(from: offset, to: offset + length, by: blockSize) {
            register.withUnsafeBufferPointer { src in
                nextRegister.withUnsafeMutableBufferPointer { dst in
                    cipher.encryptBlock(src.baseAddress!, into: dst.baseAddress!)
                }
            }
            for i in 0..<blockSize {
                register[i] = nextRegister[i]
                data[position + i] ^= register[i]
            }
        }
    }

    /// Full-block OFB decryption with strict PKCS#7 padding validation and removal.
    static func ofbDecryptUnpadded<C: BlockEncryptor>(_ input: [UInt8], cipher: C, iv: [UInt8]) throws -> [UInt8] {
        var buffer = input
        try ofbProcess(&buffer, offset: 0, length: buffer.count, cipher: cipher, iv: iv)
        return try unpadPKCS7(buffer, blockSize: cipher.blockSize)
    }

    private static func unpadPKCS7(_ buffer: [UInt8], blockSize: Int) throws -> [UInt8] {
        guard !buffer.isEmpty, buffer.count % blockSize == 0 else {
            throw GRFError.invalidEncryptedEntry("Invalid PKCS#7 padded length.")
        }
        let padding = Int(buffer[buffer.count - 1])
        guard padding >= 1 && padding <= blockSize && padding <= buffer.count else {
            throw GRFError.invalidEncryptedEntry("Invalid PKCS#7 padding byte.")
        }
        let unpaddedCount = buffer.count - padding
        for i in unpaddedCount..<buffer.count where buffer[i] != UInt8(padding) {
            throw GRFError.invalidEncryptedEntry("Invalid PKCS#7 padding bytes.")
        }
        return Array(buffer[0..<unpaddedCount])
    }
}
