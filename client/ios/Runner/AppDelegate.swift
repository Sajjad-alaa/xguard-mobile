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

    // XGuard Wave B: hardware-backed ECDSA P-256 device identity (Secure Enclave -> Keychain fallback).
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
          do {
            result(try self.ensureHardwareKey(instanceId: instanceId, forceNew: forceNew))
          } catch {
            result(FlutterError(code: "HWKEY_ERROR", message: error.localizedDescription, details: nil))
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
          do {
            result(try self.signWithHardwareKey(instanceId: instanceId, payload: payload))
          } catch {
            result(FlutterError(code: "HWKEY_ERROR", message: error.localizedDescription, details: nil))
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
    let tag = keyTag(instanceId: instanceId)
    guard let (privKey, backing) = lookupKey(tag: tag) else { return nil }
    return try? exportPublicKeyMap(privKey: privKey, backing: backing)
  }

  private func ensureHardwareKey(instanceId: String, forceNew: Bool = false) throws -> [String: Any] {
    let tag = keyTag(instanceId: instanceId)
    if forceNew {
      deleteKey(tag: tag)
    }
    let (privKey, backing): (SecKey, String)
    if let existing = lookupKey(tag: tag) {
      (privKey, backing) = existing
    } else if let seKey = try? generateKey(tag: tag, useSecureEnclave: true) {
      (privKey, backing) = (seKey, "secure_enclave")
    } else {
      let softKey = try generateKey(tag: tag, useSecureEnclave: false)
      (privKey, backing) = (softKey, "software")
    }
    return try exportPublicKeyMap(privKey: privKey, backing: backing)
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
