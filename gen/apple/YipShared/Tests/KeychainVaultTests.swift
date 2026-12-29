import XCTest
@testable import YipShared

final class KeychainVaultTests: XCTestCase {

    func testSaveAndLoadSecretData() throws {
        let vault = KeychainVault(accessGroup: "test.group.femboyisp.yip", useInMemoryStore: true)
        let key = "test_key_bytes"
        let sampleData = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03])

        try vault.saveSecret(key: key, secretData: sampleData)
        XCTAssertTrue(vault.hasSecret(key: key))

        let loaded = try vault.loadSecret(key: key)
        XCTAssertNotNil(loaded)
        XCTAssertEqual(loaded, sampleData)

        try vault.deleteSecret(key: key)
        XCTAssertFalse(vault.hasSecret(key: key))

        let reloaded = try vault.loadSecret(key: key)
        XCTAssertNil(reloaded)
    }

    func testSaveAndLoadSecretString() throws {
        let vault = KeychainVault(accessGroup: "test.group.femboyisp.yip", useInMemoryStore: true)
        let key = "test_key_string"
        let secretString = "mlkem768-quantum-secure-seed-9876543210"

        try vault.saveSecretString(key: key, secretString: secretString)
        XCTAssertTrue(vault.hasSecret(key: key))

        let loadedString = try vault.loadSecretString(key: key)
        XCTAssertEqual(loadedString, secretString)

        try vault.deleteSecretIfExists(key: key)
        XCTAssertFalse(vault.hasSecret(key: key))
    }

    func testPlaintextCopiesStayWhileTheVaultIsOnlyInMemory() throws {
        let suite = "test.yip.plaintext.\(UUID().uuidString)"
        let store = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { store.removePersistentDomain(forName: suite) }
        store.set("networks", forKey: "enrolled_profiles")
        store.set("dns", forKey: "dns_servers")

        KeychainVault(accessGroup: "test.group.femboyisp.yip", useInMemoryStore: true)
            .removePlaintextCopies(of: ["enrolled_profiles"], from: [store])
        XCTAssertEqual(store.string(forKey: "enrolled_profiles"), "networks")

        KeychainVault(accessGroup: "test.group.femboyisp.yip")
            .removePlaintextCopies(of: ["enrolled_profiles"], from: [store])
        XCTAssertNil(store.string(forKey: "enrolled_profiles"))
        XCTAssertEqual(store.string(forKey: "dns_servers"), "dns")
    }

    func testDeleteNonexistentSecretThrowsItemNotFound() {
        let vault = KeychainVault(accessGroup: "test.group.femboyisp.yip", useInMemoryStore: true)
        let key = "definitely_nonexistent_key_9999"

        XCTAssertThrowsError(try vault.deleteSecret(key: key)) { error in
            guard let keychainError = error as? KeychainError else {
                XCTFail("Expected KeychainError but got \(error)")
                return
            }
            switch keychainError {
            case .itemNotFound:
                break // Expected
            default:
                XCTFail("Expected itemNotFound but got \(keychainError)")
            }
        }
    }
}
