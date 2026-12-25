import Foundation

/// A file read that stops at a size limit, so an oversized file is refused
/// without reading all of it into memory first.
public enum BoundedRead {
    public struct TooLarge: Error, LocalizedError, Equatable {
        public let limit: Int
        public var errorDescription: String? { "The file is larger than \(limit) bytes" }
    }

    /// Reads `handle` to its end, in chunks of at most `limit + 1` bytes.
    /// Throws `TooLarge` as soon as more than `limit` bytes have arrived.
    public static func read(_ handle: FileHandle, limit: Int) throws -> Data {
        var data = Data()
        while true {
            let want = limit + 1 - data.count
            guard want > 0 else { throw TooLarge(limit: limit) }
            guard let chunk = try handle.read(upToCount: want), !chunk.isEmpty else { break }
            data.append(chunk)
            if data.count > limit { throw TooLarge(limit: limit) }
        }
        return data
    }

    /// Opens `url` and reads it with `read(_:limit:)`.
    public static func read(contentsOf url: URL, limit: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        return try read(handle, limit: limit)
    }
}
