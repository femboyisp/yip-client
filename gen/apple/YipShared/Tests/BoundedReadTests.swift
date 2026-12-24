import XCTest
@testable import YipShared

final class BoundedReadTests: XCTestCase {
    private func file(_ bytes: Int) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("bounded-\(UUID().uuidString)")
        try Data(repeating: 0x41, count: bytes).write(to: url)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    func testAFileUpToTheLimitIsReadWhole() throws {
        XCTAssertEqual(try BoundedRead.read(contentsOf: file(0), limit: 16).count, 0)
        XCTAssertEqual(try BoundedRead.read(contentsOf: file(10), limit: 16).count, 10)
        XCTAssertEqual(try BoundedRead.read(contentsOf: file(16), limit: 16).count, 16)
    }

    func testAFileOverTheLimitIsRefused() throws {
        XCTAssertThrowsError(try BoundedRead.read(contentsOf: file(17), limit: 16)) { error in
            XCTAssertEqual(error as? BoundedRead.TooLarge, BoundedRead.TooLarge(limit: 16))
        }
        XCTAssertThrowsError(try BoundedRead.read(contentsOf: file(1 << 20), limit: 256 * 1024))
    }

    func testAPipeIsReadInChunksAndStopsPastTheLimit() throws {
        // A pipe delivers data in pieces: the loop keeps reading until the
        // end or one byte past the limit.
        let pipe = Pipe()
        pipe.fileHandleForWriting.write(Data(repeating: 1, count: 10))
        pipe.fileHandleForWriting.write(Data(repeating: 2, count: 6))
        try pipe.fileHandleForWriting.close()
        XCTAssertEqual(try BoundedRead.read(pipe.fileHandleForReading, limit: 16).count, 16)

        let over = Pipe()
        over.fileHandleForWriting.write(Data(repeating: 1, count: 12))
        over.fileHandleForWriting.write(Data(repeating: 2, count: 12))
        try over.fileHandleForWriting.close()
        XCTAssertThrowsError(try BoundedRead.read(over.fileHandleForReading, limit: 16))
    }
}
