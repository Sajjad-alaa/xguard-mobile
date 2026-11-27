import CryptoKit
import DeviceCheck
import Flutter
import Security
import UIKit
import flutter_local_notifications

private let hwKeyMaxPayloadBytes = 4096
private let hwKeyAllowedPrefixes = [
  "xguard-hwkey-register-v1\n",
  "xguard-hwkey-rotate-v1\n",
  "xguard-posture-report-v1\n",
  "xguard-posture-connect-v2\n",
  "xguard-mfa-start-v2\n",
]
private let p256SpkiHeader: [UInt8] = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]
private let appAttestKeychainService = "local.xguard.mobile.appattest"

private struct StoredAppAttestKey: Codable {
  let keyId: String
  let publicKeySpkiB64: String
}

private enum CborParseValue {
  case unsigned(UInt64)
  case negative(Int64)
  case bytes(Data)
  case text(String)
  case array([CborParseValue])
  case map([(CborParseValue, CborParseValue)])
  case other
}

private struct CborCursor {
  let data: Data
  var offset: Int = 0

  mutating func readByte() -> UInt8? {
    guard offset < data.count else { return nil }
    let b = data[data.index(data.startIndex, offsetBy: offset)]
    offset += 1
    return b
  }

  mutating func readBytes(_ count: Int) -> Data? {
    guard count >= 0, offset + count <= data.count else { return nil }
    let start = data.index(data.startIndex, offsetBy: offset)
    let end = data.index(start, offsetBy: count)
    offset += count
    return data[start..<end]
  }

  mutating func readArgument(_ info: UInt8) -> UInt64? {
    switch info {
    case 0...23:
      return UInt64(info)
    case 24:
      return readByte().map(UInt64.init)
    case 25:
      guard let raw = readBytes(2) else { return nil }
      return raw.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    case 26:
      guard let raw = readBytes(4) else { return nil }
      return raw.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    case 27:
      guard let raw = readBytes(8) else { return nil }
      return raw.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    default:
      return nil
    }
  }

  mutating func parseItem(depth: Int = 0) -> CborParseValue? {
    guard depth < 16, let initial = readByte() else { return nil }
    let major = initial >> 5
    let info = initial & 0x1f
    guard let arg = readArgument(info) else { return nil }
    switch major {
    case 0:
      return .unsigned(arg)
    case 1:
      return .negative(-1 - Int64(bitPattern: arg))
    case 2:
      guard arg <= 65536, let bytes = readBytes(Int(arg)) else { return nil }
      return .bytes(bytes)
    case 3:
      guard arg <= 65536, let bytes = readBytes(Int(arg)),
            let str = String(data: bytes, encoding: .utf8)
      else { return nil }
      return .text(str)
    case 4:
      guard arg <= 128 else { return nil }
      var items: [CborParseValue] = []
      items.reserveCapacity(Int(arg))
      for _ in 0..<arg {
        guard let item = parseItem(depth: depth + 1) else { return nil }
        items.append(item)
      }
      return .array(items)
    case 5:
      guard arg <= 128 else { return nil }
      var pairs: [(CborParseValue, CborParseValue)] = []
      pairs.reserveCapacity(Int(arg))
      for _ in 0..<arg {
        guard let k = parseItem(depth: depth + 1),
              let v = parseItem(depth: depth + 1)
        else { return nil }
        pairs.append((k, v))
      }
      return .map(pairs)
    case 6:
      return parseItem(depth: depth + 1)
    default:
      return .other
    }
  }
}

private func extractAppAttestLeafSpki(attestationObject: Data) -> Data? {
  var cursor = CborCursor(data: attestationObject)
  guard case .map(let root) = cursor.parseItem() else { return nil }
  let attStmt = root.first { pair in
    if case .text("attStmt") = pair.0 { return true }
    return false
  }?.1
  guard case .map(let stmtMap) = attStmt else { return nil }
  let x5c = stmtMap.first { pair in
    if case .text("x5c") = pair.0 { return true }
    return false
  }?.1
  guard case .array(let certs) = x5c,
        let firstCert = certs.first,
        case .bytes(let leafDer) = firstCert,
        let cert = SecCertificateCreateWithData(nil, leafDer as CFData),
        let pubKey = SecCertificateCopyKey(cert)
  else {
    return nil
  }
  var exportErr: Unmanaged<CFError>?
  guard let rawPoint = SecKeyCopyExternalRepresentation(pubKey, &exportErr) as Data?,
        rawPoint.count == 65,
        rawPoint.first == 0x04
  else {
    return nil
  }
  var spki = Data(p256SpkiHeader)
  spki.append(rawPoint)
  return spki
}

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // This is required to make any communication available in the action isolate.
    FlutterLocalNotificationsPlugin.setPluginRegistrantCallback { (registry) in
      GeneratedPluginRegistrant.register(with: registry)
    }

    UNUserNotificationCenter.current().delegate = self as? UNUserNotificationCenterDelegate

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // XGuard device posture: read-only facts. An MDM that manages the app delivers a managed
    // app configuration under this key; its presence means the app (and so the device) is
    // managed.
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "XGuardPosture") {
      let channel = FlutterMethodChannel(
        name: "local.xguard.mobile/posture", binaryMessenger: registrar.messenger())
      channel.setMethodCallHandler { call, result in
        switch call.method {
        case "facts":
          let managed =
            UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed") != nil
          result(["managedAppConfig": managed])
        default:
          result(FlutterMethodNotImplemented)
        }
      }
    }

    // XGuard Wave B + Cross-OS Attestation:
    // Apple App Attest (when challenge provided & hardware supported) -> Secure Enclave SecKey -> Keychain fallback.
    if let hwRegistrar = engineBridge.pluginRegistry.registrar(forPlugin: "XGuardHwKey") {
      let hwChannel = FlutterMethodChannel(
        name: "local.xguard.mobile/hwkey", binaryMessenger: hwRegistrar.messenger())
      hwChannel.setMethodCallHandler { [weak self] call, result in
        guard let self = self else {
          result(FlutterError(code: "DEALLOCATED", message: "AppDelegate released", details: nil))
          return
        }
        let args = call.arguments as? [String: Any]
        guard let instanceId = args?["instanceId"] as? String, !instanceId.isEmpty else {
          result(FlutterError(code: "INVALID_ARGS", message: "instanceId is required", details: nil))
          return
        }
        switch call.method {
        case "keyInfo":
          result(self.hardwareKeyInfo(instanceId: instanceId))
        case "ensureKey":
          let forceNew = (args?["forceNew"] as? Bool) ?? false
          let attestationChallenge = args?["attestationChallenge"] as? String
          self.ensureHardwareKeyAsync(
            instanceId: instanceId,
            attestationChallenge: attestationChallenge,
            forceNew: forceNew
          ) { outcome in
            DispatchQueue.main.async {
              switch outcome {
              case .success(let map):
                result(map)
              case .failure(let err):
                result(FlutterError(code: "HWKEY_ERROR", message: err.localizedDescription, details: nil))
              }
            }
          }
        case "sign":
          guard let typed = args?["payload"] as? FlutterStandardTypedData else {
            result(FlutterError(code: "INVALID_ARGS", message: "payload bytes required", details: nil))
            return
          }
          let payload = typed.data
          guard self.isAllowedSigningPayload(payload) else {
            result(FlutterError(
              code: "DISALLOWED_PAYLOAD",
              message: "payload exceeds bounds or lacks an allowed XGuard prefix",
              details: nil))
            return
          }
          self.signWithHardwareKeyAsync(instanceId: instanceId, payload: payload) { outcome in
            DispatchQueue.main.async {
              switch outcome {
              case .success(let sig):
                result(sig)
              case .failure(let err):
                result(FlutterError(code: "HWKEY_ERROR", message: err.localizedDescription, details: nil))
              }
            }
          }
        default:
          result(FlutterMethodNotImplemented)
        }
      }
    }
  }

  private func isAllowedSigningPayload(_ payload: Data) -> Bool {
    guard !payload.isEmpty, payload.count <= hwKeyMaxPayloadBytes else { return false }
    guard let text = String(data: payload, encoding: .utf8) else { return false }
    return hwKeyAllowedPrefixes.contains { text.hasPrefix($0) }
  }

  private func loadAppAttestRecord(instanceId: String) -> StoredAppAttestKey? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: appAttestKeychainService,
      kSecAttrAccount as String: instanceId,
      kSecReturnData as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else { return nil }
    return try? JSONDecoder().decode(StoredAppAttestKey.self, from: data)
  }

  private func saveAppAttestRecord(instanceId: String, record: StoredAppAttestKey) throws {
    deleteAppAttestRecord(instanceId: instanceId)
    let data = try JSONEncoder().encode(record)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: appAttestKeychainService,
      kSecAttrAccount as String: instanceId,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecValueData as String: data,
    ]
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw NSError(domain: "XGuardHwKey", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed saving App Attest key"])
    }
  }

  private func deleteAppAttestRecord(instanceId: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: appAttestKeychainService,
      kSecAttrAccount as String: instanceId,
    ]
    SecItemDelete(query as CFDictionary)
  }

  private func keyTag(instanceId: String) -> Data {
    let encoded = Data(instanceId.utf8).base64EncodedString()
    return Data("local.xguard.mobile.hwkey.\(encoded)".utf8)
  }

  private func lookupKey(tag: Data, backingOverride: String? = nil) -> (SecKey, String)? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
      kSecReturnAttributes as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let dict = item as? [String: Any] else { return nil }
    guard let keyRef = dict[kSecValueRef as String] else { return nil }
    let secKey = keyRef as! SecKey
    let tokenId = dict[kSecAttrTokenID as String] as? String
    let backing = backingOverride
      ?? (tokenId == (kSecAttrTokenIDSecureEnclave as String) ? "secure_enclave" : "software")
    return (secKey, backing)
  }

  private func generateKey(tag: Data, useSecureEnclave: Bool) throws -> SecKey {
    var privateAttrs: [String: Any] = [
      kSecAttrIsPermanent as String: true,
      kSecAttrApplicationTag as String: tag,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    if useSecureEnclave {
      if let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        .privateKeyUsage,
        nil)
      {
        privateAttrs[kSecAttrAccessControl as String] = access
      }
    }
    var params: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecPrivateKeyAttrs as String: privateAttrs,
    ]
    if useSecureEnclave {
      params[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    }
    var err: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(params as CFDictionary, &err) else {
      throw err?.takeRetainedValue() ?? NSError(domain: "XGuardHwKey", code: -1)
    }
    return key
  }

  private func deleteKey(tag: Data) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
    SecItemDelete(query as CFDictionary)
  }

  private func exportPublicKeyMap(privKey: SecKey, backing: String) throws -> [String: Any] {
    guard let pubKey = SecKeyCopyPublicKey(privKey) else {
      throw NSError(domain: "XGuardHwKey", code: -2, userInfo: [NSLocalizedDescriptionKey: "No public key"])
    }
    var exportErr: Unmanaged<CFError>?
    guard let rawPoint = SecKeyCopyExternalRepresentation(pubKey, &exportErr) as Data?,
          rawPoint.count == 65,
          rawPoint.first == 0x04
    else {
      throw exportErr?.takeRetainedValue()
        ?? NSError(domain: "XGuardHwKey", code: -3, userInfo: [NSLocalizedDescriptionKey: "Invalid EC point"])
    }
    var spki = Data(p256SpkiHeader)
    spki.append(rawPoint)
    return [
      "publicKeySpkiB64": spki.base64EncodedString(),
      "backing": backing,
    ]
  }

  private func hardwareKeyInfo(instanceId: String) -> [String: Any]? {
    if #available(iOS 14.0, *),
       DCAppAttestService.shared.isSupported,
       let record = loadAppAttestRecord(instanceId: instanceId)
    {
      return [
        "publicKeySpkiB64": record.publicKeySpkiB64,
        "backing": "secure_enclave",
      ]
    }
    let tag = keyTag(instanceId: instanceId)
    guard let (privKey, backing) = lookupKey(tag: tag) else { return nil }
    return try? exportPublicKeyMap(privKey: privKey, backing: backing)
  }

  private func ensureHardwareKeyAsync(
    instanceId: String,
    attestationChallenge: String?,
    forceNew: Bool,
    completion: @escaping (Result<[String: Any], Error>) -> Void
  ) {
    let tag = keyTag(instanceId: instanceId)
    if forceNew {
      deleteAppAttestRecord(instanceId: instanceId)
      deleteKey(tag: tag)
    }
    if #available(iOS 14.0, *), DCAppAttestService.shared.isSupported {
      if !forceNew, let record = loadAppAttestRecord(instanceId: instanceId) {
        completion(.success([
          "publicKeySpkiB64": record.publicKeySpkiB64,
          "backing": "secure_enclave",
        ]))
        return
      }
      if let challenge = attestationChallenge, !challenge.isEmpty {
        let clientDataHash = Data(SHA256.hash(data: Data(challenge.utf8)))
        DCAppAttestService.shared.generateKey { [weak self] keyId, genErr in
          guard let self = self else { return }
          guard let keyId = keyId, genErr == nil else {
            completion(self.ensureSecKeyFallback(instanceId: instanceId, tag: tag))
            return
          }
          DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash) { attestationObject, attErr in
            guard let attestationObject = attestationObject,
                  attErr == nil,
                  let spkiDer = extractAppAttestLeafSpki(attestationObject: attestationObject)
            else {
              completion(self.ensureSecKeyFallback(instanceId: instanceId, tag: tag))
              return
            }
            let spkiB64 = spkiDer.base64EncodedString()
            do {
              try self.saveAppAttestRecord(
                instanceId: instanceId,
                record: StoredAppAttestKey(keyId: keyId, publicKeySpkiB64: spkiB64)
              )
              self.deleteKey(tag: tag)
              completion(.success([
                "publicKeySpkiB64": spkiB64,
                "backing": "secure_enclave",
                "attestation": [
                  "format": "apple_app_attest",
                  "certificateChainB64": [String](),
                  "attestationObjectB64": attestationObject.base64EncodedString(),
                ],
              ]))
            } catch {
              completion(.failure(error))
            }
          }
        }
        return
      }
    }
    completion(ensureSecKeyFallback(instanceId: instanceId, tag: tag))
  }

  private func ensureSecKeyFallback(instanceId: String, tag: Data) -> Result<[String: Any], Error> {
    do {
      let (privKey, backing): (SecKey, String)
      if let existing = lookupKey(tag: tag) {
        (privKey, backing) = existing
      } else if let seKey = try? generateKey(tag: tag, useSecureEnclave: true) {
        (privKey, backing) = (seKey, "secure_enclave")
      } else {
        let softKey = try generateKey(tag: tag, useSecureEnclave: false)
        (privKey, backing) = (softKey, "software")
      }
      return .success(try exportPublicKeyMap(privKey: privKey, backing: backing))
    } catch {
      return .failure(error)
    }
  }

  private func signWithHardwareKeyAsync(
    instanceId: String,
    payload: Data,
    completion: @escaping (Result<String, Error>) -> Void
  ) {
    if #available(iOS 14.0, *),
       DCAppAttestService.shared.isSupported,
       let record = loadAppAttestRecord(instanceId: instanceId)
    {
      let clientDataHash = Data(SHA256.hash(data: payload))
      DCAppAttestService.shared.generateAssertion(record.keyId, clientDataHash: clientDataHash) { assertion, err in
        if let assertion = assertion, err == nil {
          completion(.success(assertion.base64EncodedString()))
        } else {
          completion(.failure(err ?? NSError(domain: "XGuardHwKey", code: -6, userInfo: [NSLocalizedDescriptionKey: "App Attest assertion failed"])))
        }
      }
      return
    }
    completion(Result {
      try signWithHardwareKey(instanceId: instanceId, payload: payload)
    })
  }

  private func signWithHardwareKey(instanceId: String, payload: Data) throws -> String {
    let tag = keyTag(instanceId: instanceId)
    guard let existing = lookupKey(tag: tag) else {
      throw NSError(domain: "XGuardHwKey", code: -4, userInfo: [NSLocalizedDescriptionKey: "Hardware key missing"])
    }
    let privKey = existing.0
    var signErr: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(
      privKey,
      .ecdsaSignatureMessageX962SHA256,
      payload as CFData,
      &signErr) as Data?
    else {
      throw signErr?.takeRetainedValue() ?? NSError(domain: "XGuardHwKey", code: -5)
    }
    return sig.base64EncodedString()
  }
}
