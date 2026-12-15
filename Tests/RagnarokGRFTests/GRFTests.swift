//
//  GRFTests.swift
//  RagnarokGRFTests
//
//  Created by Leon Li on 2020/5/4.
//

import Foundation
import Testing
@testable import RagnarokGRF

// Test data source: https://github.com/arminherling/GRF
@Test(arguments: [
    ("test102.grf", UInt32(0x102)),
    ("test103.grf", UInt32(0x103)),
    ("test200.grf", UInt32(0x200)),
    ("test300.grf", UInt32(0x300)),
])
func grfFixtureExtraction(path: String, expectedVersion: UInt32) throws {
    let resourceURL = Bundle.module.resourceURL!
    let grfURL = resourceURL.appendingPathComponent(path)
    let archive = try GRFArchive(url: grfURL)

    #expect(archive.version == expectedVersion)
    #expect(archive.entryCount == 9)

    let expectedNames = [
        "0_Tex1.bmp",
        "11001.txt",
        "balls.wav",
        "idnum2itemdesctable.txt",
        "idnum2itemdisplaynametable.txt",
        "loading00.jpg",
        "monstertalktable.xml",
        "resnametable.txt",
        "t2_배경1-1.bmp",
    ]

    let dataURL = resourceURL.appendingPathComponent("data")
    for name in expectedNames {
        let entryPath = GRFPath(components: ["data", name])
        let entryData = try archive.contentsOfEntryNode(at: entryPath)
        let fileData = try Data(contentsOf: dataURL.appendingPathComponent(name))
        #expect(entryData == fileData)
        #expect(archive.sizeOfEntryNode(at: entryPath) == fileData.count)
    }
}
