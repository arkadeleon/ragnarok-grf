# Ragnarok GRF

A Swift package for reading GRF archive files used in Ragnarok Online.

GRF is the proprietary archive format used by Gravity's Ragnarok Online client to store game assets — textures, sounds, maps, scripts, and more. This library parses GRF archives (`0x100`–`0x103`, `0x200`–`0x201`, `0x300`), handles legacy DES and modern Gravity encrypted entries, and decompresses entries on demand with thread-safe concurrent reads.

## Requirements

- Swift 6.0+
- macOS 12+ / iOS 15+ / Linux

On Linux, install the zlib development headers first (e.g. `apt-get install zlib1g-dev`).

## Installation

Add the package to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/arkadeleon/ragnarok-grf", branch: "master"),
]
```

Then add `RagnarokGRF` as a dependency of your target:

```swift
.target(
    name: "MyTarget",
    dependencies: [
        .product(name: "RagnarokGRF", package: "ragnarok-grf"),
    ]
)
```

## Usage

### Open an archive

`GRFArchive` is an immutable, `Sendable` class backed by `mmap` (with automatic `pread` fallback) or in-memory `Data`. All queries and reads are synchronous and safe to call concurrently from multiple threads or a `TaskGroup`.

```swift
import RagnarokGRF

let url = URL(fileURLWithPath: "/path/to/data.grf")
let archive = try GRFArchive(url: url)

// Or open from in-memory Data:
// let archive = try GRFArchive(data: rawData)
```

### List entries

```swift
for entry in archive.entries {
    print("\(entry.path.string) (\(entry.originalSize) bytes)")
}
```

### Build a directory tree

```swift
let rootDirectory = GRFDirectory(entries: archive.entries)
if let dataDirectory = rootDirectory.subdirectory(named: "data") {
    for subdirectory in dataDirectory.subdirectories {
        print("[DIR]  \(subdirectory.path.lastComponent)")
    }
    for entry in dataDirectory.entries {
        print("[FILE] \(entry.path.lastComponent)")
    }
}
```

### Read a file

```swift
let path = GRFPath(string: "data/texture/유저인터페이스/bgi_temp.bmp")

do {
    let data = try archive.contentsOfEntry(at: path)
    // use data ...
} catch {
    print("Failed to read entry: \(error)")
}
```

## Supported formats

| Version | Description |
|---------|-------------|
| 0x100   | GRF 1.00 — nibble-swapped filenames, DES-encrypted entries |
| 0x101–0x103 | GRF 1.01–1.03 — DES-encrypted filenames and entries |
| 0x200   | GRF 2.00 — zlib-compressed table, 32-bit offsets |
| 0x201   | GRF 2.01 — zlib-compressed table, 32-bit offsets, key block support |
| 0x300   | GRF 3.00 — `"Event Horizon\0"` signature, 64-bit offsets, encrypted entries & key blocks |

LZMA-compressed archives (magic byte `0x00` in the compressed stream) are not supported.

## Error handling

All errors are typed as `GRFError`:

```swift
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
```

## License

Ragnarok GRF is released under the GNU General Public License v3.0. See [LICENSE](LICENSE) for details.
