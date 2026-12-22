import Security
import XCTest
@testable import AppAttestStorage

final class SessionVaultKeychainErrorTests: XCTestCase {
  func testMapsKeychainFailuresAndBridgesOnlyTheOperationAndStatus() {
    let cases: [(SessionVaultKeychainError.Operation, OSStatus, SessionVaultError)] = [
      (.read, errSecNotAvailable, .unavailable),
      (.read, errSecInteractionNotAllowed, .locked),
      (.update, errSecAuthFailed, .locked),
      (.add, errSecDuplicateItem, .storage),
    ]
    for (operation, status, expected) in cases {
      let failure = SessionVaultKeychainError(operation: operation, status: status)
      XCTAssertEqual(failure.vaultError, expected)
      XCTAssertEqual(failure.bridgeError.domain, "DeviceAttestation.SessionVault.Keychain")
      XCTAssertEqual(failure.bridgeError.userInfo["keychainOperation"] as? String, operation.rawValue)
      XCTAssertEqual(failure.bridgeError.userInfo["keychainStatus"] as? Int, Int(status))
      XCTAssertEqual(failure.bridgeError.userInfo.count, 2)
    }
  }
}
