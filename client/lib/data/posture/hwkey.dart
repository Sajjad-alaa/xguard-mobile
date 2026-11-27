// XGuard Wave B: hardware-bound ECDSA P-256 device identity for mobile.
//
// Keys live inside Android StrongBox/TEE or iOS Secure Enclave (with Keychain
// fallback) behind `local.xguard.mobile/hwkey`. The native layer refuses to sign
// any payload outside the domain-separated XGuard prefixes, and never creates a
// key while signing.
//
// - Registration: the key is generated inside the registration flow, after Core
//   issued its challenge, with that challenge as the Android Key Attestation
//   challenge, so Core receives (and verifies) the full attestation chain. An
//   existing key that Core does not hold is replaced the same way. iOS sends no
//   attestation (App Attest is not wired).
// - Posture connect and MFA start are signed over a single-use nonce Core issues
//   for that purpose and location (`key/sign-challenge`); there is no
//   client-chosen timestamp or nonce.

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:mobile/data/posture/posture.dart';
import 'package:shared_preferences/shared_preferences.dart';

const int hwKeyMaxSigningPayloadBytes = 4096;

const List<String> hwKeyAllowedPrefixes = [
  'xguard-hwkey-register-v1\n',
  'xguard-hwkey-rotate-v1\n',
  'xguard-posture-report-v1\n',
  'xguard-posture-connect-v2\n',
  'xguard-mfa-start-v2\n',
];

/// What a Core-issued signing nonce is for (`HardwareKeySignaturePurpose`).
enum HwSignPurpose {
  postureConnect(1),
  mfaStart(2),
  keyRotate(3);

  final int wire;

  const HwSignPurpose(this.wire);
}

final _serverNonce = RegExp(r'^[0-9a-f]{64}$');

/// Whether [nonce] looks like a Core-issued nonce (64 lowercase hex characters).
bool isServerNonce(String nonce) => _serverNonce.hasMatch(nonce);

/// Core already holds a hardware key for this device (`409` at `key/challenge`).
class HardwareKeyConflictException implements Exception {
  const HardwareKeyConflictException();

  @override
  String toString() => 'The device already has a registered hardware key';
}

/// Requests a Core-issued signing nonce (`key/sign-challenge`).
typedef SignChallengeRequester =
    Future<String> Function(
      Uri url, {
      required String pubkey,
      required String token,
      required int locationId,
      required HwSignPurpose purpose,
    });

const _sharedPrefPrefix = 'xguard_hwkey_fp_';

enum HardwareKeyBacking {
  software(1, 'software'),
  tee(2, 'tee'),
  tpm(3, 'tpm'),
  secureEnclave(4, 'secure_enclave'),
  strongbox(5, 'strongbox');

  final int wire;
  final String canonicalName;

  const HardwareKeyBacking(this.wire, this.canonicalName);

  static HardwareKeyBacking parse(Object? value) => switch (value) {
    'tee' || 2 => tee,
    'tpm' || 3 => tpm,
    'secure_enclave' || 'secureEnclave' || 4 => secureEnclave,
    'strongbox' || 5 => strongbox,
    _ => software,
  };
}

class HardwareKeyAttestation {
  final String format;
  final List<String> certificateChainB64;
  final String? attestationObjectB64;

  const HardwareKeyAttestation({
    required this.format,
    required this.certificateChainB64,
    this.attestationObjectB64,
  });

  Map<String, dynamic> toJson() => {
    'format': format,
    'certificate_chain_b64': certificateChainB64,
    'attestation_object_b64': ?attestationObjectB64,
  };

  static HardwareKeyAttestation? fromMap(Object? raw) {
    if (raw is! Map) return null;
    final format = raw['format'];
    if (format is! String || format.isEmpty) return null;
    final chainRaw = raw['certificateChainB64'];
    final chain = chainRaw is List
        ? chainRaw.whereType<String>().where((s) => s.isNotEmpty).toList(growable: false)
        : const <String>[];
    final obj = raw['attestationObjectB64'];
    final attestationObjectB64 = obj is String && obj.isNotEmpty ? obj : null;
    if (chain.isEmpty && attestationObjectB64 == null) return null;
    return HardwareKeyAttestation(
      format: format,
      certificateChainB64: chain,
      attestationObjectB64: attestationObjectB64,
    );
  }
}

class HardwareKeyPublic {
  final Uint8List spkiDer;
  final String publicKeySpkiB64;
  final String fingerprint;
  final HardwareKeyBacking backing;
  final HardwareKeyAttestation? attestation;

  HardwareKeyPublic({
    required this.spkiDer,
    required this.publicKeySpkiB64,
    required this.backing,
    this.attestation,
  }) : fingerprint = spkiFingerprint(spkiDer);
}

class HardwareKeySignature {
  final String keyFingerprint;
  final int timestamp;
  final String nonce;
  final String signature;

  const HardwareKeySignature({
    required this.keyFingerprint,
    required this.timestamp,
    required this.nonce,
    required this.signature,
  });

  Map<String, dynamic> toJson() => {
    'key_fingerprint': keyFingerprint,
    'timestamp': timestamp,
    'nonce': nonce,
    'signature': signature,
  };
}

/// Computes the lowercase hex SHA-256 fingerprint of canonical SPKI DER bytes.
String spkiFingerprint(List<int> spkiDer) => sha256.convert(spkiDer).toString();

/// Validates the domain-separation prefix allowlist before invoking native signing.
bool isAllowedHwKeyPayload(Uint8List payload) {
  if (payload.isEmpty || payload.length > hwKeyMaxSigningPayloadBytes) {
    return false;
  }
  final text = utf8.decode(payload, allowMalformed: true);
  return hwKeyAllowedPrefixes.any(text.startsWith);
}

Uint8List hwRegisterMessage(
  String devicePubkey,
  String nonce,
  HardwareKeyBacking backing,
  String fingerprint,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-hwkey-register-v1\n$devicePubkey\n$nonce\n${backing.canonicalName}\n$fingerprint',
  ),
);

Uint8List hwReportMessage(
  int locationId,
  String devicePubkey,
  String nonce,
  int sequence,
  String effectiveDigest,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-posture-report-v1\n$locationId\n$devicePubkey\n$nonce\n$sequence\n$effectiveDigest',
  ),
);

Uint8List hwConnectMessage(
  int locationId,
  String devicePubkey,
  String nonce,
  String factsDigest,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-posture-connect-v2\n$locationId\n$devicePubkey\n$nonce\n$factsDigest',
  ),
);

Uint8List hwMfaStartMessage(
  int locationId,
  String devicePubkey,
  String nonce,
  String factsDigest,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-mfa-start-v2\n$locationId\n$devicePubkey\n$nonce\n$factsDigest',
  ),
);

Uint8List hwRotateMessage(
  String devicePubkey,
  String nonce,
  String oldFingerprint,
  String newFingerprint,
  HardwareKeyBacking backing,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-hwkey-rotate-v1\n$devicePubkey\n$nonce\n$oldFingerprint\n$newFingerprint\n${backing.canonicalName}',
  ),
);

void _writeVarint(BytesBuilder out, int value) {
  var v = value;
  while (v >= 0x80) {
    out.addByte((v & 0x7f) | 0x80);
    v = v >> 7;
  }
  out.addByte(v & 0x7f);
}

void _writeVarintField(BytesBuilder out, int fieldNumber, int value) {
  _writeVarint(out, (fieldNumber << 3) | 0);
  _writeVarint(out, value);
}

void _writeBoolField(BytesBuilder out, int fieldNumber, bool value) {
  _writeVarintField(out, fieldNumber, value ? 1 : 0);
}

void _writeStringField(BytesBuilder out, int fieldNumber, String value) {
  final bytes = utf8.encode(value);
  _writeVarint(out, (fieldNumber << 3) | 2);
  _writeVarint(out, bytes.length);
  out.add(bytes);
}

void _writeMessageField(BytesBuilder out, int fieldNumber, Uint8List bytes) {
  _writeVarint(out, (fieldNumber << 3) | 2);
  _writeVarint(out, bytes.length);
  out.add(bytes);
}

Uint8List _encodeEdrAgent(PostureEdrAgent agent) {
  final out = BytesBuilder(copy: false);
  if (agent.id.isNotEmpty) _writeStringField(out, 1, agent.id);
  if (agent.running) _writeBoolField(out, 2, true);
  if (agent.vendorSigned case final v?) _writeBoolField(out, 3, v);
  if (agent.signer case final v?) _writeStringField(out, 4, v);
  return out.toBytes();
}

Uint8List _encodeCustomCheckResult(PostureCustomCheckResult result) {
  final out = BytesBuilder(copy: false);
  if (result.id.isNotEmpty) _writeStringField(out, 1, result.id);
  if (result.outcome.wire != 0) _writeVarintField(out, 2, result.outcome.wire);
  if (result.matchedDetail case final v?) _writeStringField(out, 3, v);
  return out.toBytes();
}

Uint8List _encodeWindowsAvStatus(PostureWindowsAvStatus av) {
  final out = BytesBuilder(copy: false);
  if (av.productName.isNotEmpty) _writeStringField(out, 1, av.productName);
  if (av.productState case final v?) _writeVarintField(out, 2, v);
  if (av.enabled) _writeBoolField(out, 3, true);
  if (av.definitionsUpToDate) _writeBoolField(out, 4, true);
  if (av.realtimeProtectionEnabled case final v?) _writeBoolField(out, 5, v);
  if (av.signatureAgeDays case final v?) _writeVarintField(out, 6, v);
  return out.toBytes();
}

/// Canonical protobuf3 digest of `DevicePostureFacts` with `collected_at` zeroed
/// (matches Core `continuous::digest::facts_digest` byte-for-byte).
String canonicalFactsDigest(DevicePostureFacts facts) {
  final out = BytesBuilder(copy: false);
  // Field order MUST be strictly ascending by proto field number.
  if (facts.os.wire != 0) _writeVarintField(out, 1, facts.os.wire);
  if (facts.osVersion case final v?) _writeStringField(out, 2, v);
  if (facts.osName case final v?) _writeStringField(out, 3, v);
  if (facts.clientVersion.isNotEmpty) {
    _writeStringField(out, 5, facts.clientVersion);
  }
  if (facts.diskEncrypted case final v?) _writeBoolField(out, 6, v);
  if (facts.screenLockEnabled case final v?) _writeBoolField(out, 8, v);
  if (facts.deviceIntegrity case final v?) _writeBoolField(out, 11, v);
  if (facts.securityPatchDate case final v?) _writeStringField(out, 13, v);
  // Field 14 (`collected_at`) is always zeroed -> omitted in proto3.
  if (facts.factsRevision != 0) _writeVarintField(out, 15, facts.factsRevision);
  for (final agent in facts.edrAgents) {
    _writeMessageField(out, 16, _encodeEdrAgent(agent));
  }
  if (facts.mdmEnrolled case final v?) _writeBoolField(out, 22, v);
  if (facts.developerOptionsEnabled case final v?) _writeBoolField(out, 28, v);
  if (facts.adbEnabled case final v?) _writeBoolField(out, 29, v);
  for (final result in facts.customCheckResults) {
    _writeMessageField(out, 30, _encodeCustomCheckResult(result));
  }
  for (final av in facts.windowsAvProducts) {
    _writeMessageField(out, 31, _encodeWindowsAvStatus(av));
  }
  if (facts.catalogVersion case final v?) _writeStringField(out, 32, v);
  if (facts.avSignatureAgeDays case final v?) _writeVarintField(out, 33, v);
  if (facts.catalogDigest case final v?) _writeStringField(out, 34, v);

  return sha256.convert(out.toBytes()).toString();
}

/// Platform delegate for `local.xguard.mobile/hwkey` (injectable in unit tests).
abstract class HardwareKeyPlatform {
  /// The existing key of [instanceId], or null. Never creates one.
  Future<HardwareKeyPublic?> keyInfo(String instanceId);

  /// Returns the key of [instanceId], creating it when missing. With [forceNew]
  /// any existing key is deleted first. [attestationChallenge] (Core's nonce)
  /// becomes the Android Key Attestation challenge of a new key.
  Future<HardwareKeyPublic> ensureKey(
    String instanceId, {
    String? attestationChallenge,
    bool forceNew = false,
  });

  /// Signs with the existing key; fails when there is none.
  Future<String> sign(String instanceId, Uint8List payload);
}

HardwareKeyPublic _keyFromMap(Map<String, dynamic> res) {
  final spkiB64 = res['publicKeySpkiB64'] as String? ?? '';
  final spki = Uint8List.fromList(base64Decode(spkiB64));
  return HardwareKeyPublic(
    spkiDer: spki,
    publicKeySpkiB64: spkiB64,
    backing: HardwareKeyBacking.parse(res['backing']),
    attestation: HardwareKeyAttestation.fromMap(res['attestation']),
  );
}

class MethodChannelHardwareKeyPlatform implements HardwareKeyPlatform {
  static const _channel = MethodChannel('local.xguard.mobile/hwkey');

  const MethodChannelHardwareKeyPlatform();

  @override
  Future<HardwareKeyPublic?> keyInfo(String instanceId) async {
    final res = await _channel.invokeMapMethod<String, dynamic>('keyInfo', {
      'instanceId': instanceId,
    });
    return res == null ? null : _keyFromMap(res);
  }

  @override
  Future<HardwareKeyPublic> ensureKey(
    String instanceId, {
    String? attestationChallenge,
    bool forceNew = false,
  }) async {
    final res = await _channel.invokeMapMethod<String, dynamic>('ensureKey', {
      'instanceId': instanceId,
      'attestationChallenge': ?attestationChallenge,
      'forceNew': forceNew,
    });
    if (res == null) {
      throw PlatformException(
        code: 'HWKEY_NULL',
        message: 'ensureKey returned null',
      );
    }
    return _keyFromMap(res);
  }

  @override
  Future<String> sign(String instanceId, Uint8List payload) async {
    final sig = await _channel.invokeMethod<String>('sign', {
      'instanceId': instanceId,
      'payload': payload,
    });
    if (sig == null || sig.isEmpty) {
      throw PlatformException(
        code: 'HWKEY_NULL',
        message: 'sign returned empty signature',
      );
    }
    return sig;
  }
}

class HardwareKeyClient {
  final HardwareKeyPlatform _platform;
  final Map<String, String> _memoryRegistered = {};

  HardwareKeyClient({HardwareKeyPlatform? platform})
    : _platform = platform ?? const MethodChannelHardwareKeyPlatform();

  /// Signs a canonical message with the existing key (never creates one).
  Future<({String signature, String fingerprint})> signPayload(
    String instanceId,
    Uint8List payload,
  ) async {
    if (!isAllowedHwKeyPayload(payload)) {
      throw ArgumentError('Payload lacks an allowed XGuard signing prefix');
    }
    final key = await _platform.keyInfo(instanceId);
    if (key == null) {
      throw StateError('No hardware key for this instance');
    }
    final signature = await _platform.sign(instanceId, payload);
    return (signature: signature, fingerprint: key.fingerprint);
  }

  /// The fingerprint Core holds for [instanceUuid] when it is this device's
  /// current key, otherwise null.
  Future<String?> registeredFingerprint(String instanceUuid) async {
    final key = await _platform.keyInfo(instanceUuid);
    if (key == null) return null;
    final cached = await _readRegisteredFingerprint(instanceUuid);
    return cached == key.fingerprint ? cached : null;
  }

  /// Signs a posture connect or MFA start for [locationId] over a nonce Core
  /// issued for that purpose and location. Returns null when this device has no
  /// registered key (an unregistered device sends unsigned requests).
  Future<HardwareKeySignature?> signStart({
    required Uri proxyUrl,
    required String instanceUuid,
    required String devicePubkey,
    required String token,
    required int locationId,
    required HwSignPurpose purpose,
    required String factsDigest,
    required SignChallengeRequester requestSignChallenge,
  }) async {
    if (purpose == HwSignPurpose.keyRotate) {
      throw ArgumentError('Only posture connect and MFA start are signed here');
    }
    final fingerprint = await registeredFingerprint(instanceUuid);
    if (fingerprint == null) return null;
    final nonce = await requestSignChallenge(
      proxyUrl,
      pubkey: devicePubkey,
      token: token,
      locationId: locationId,
      purpose: purpose,
    );
    if (!isServerNonce(nonce)) {
      throw const FormatException('Invalid signing challenge from Core');
    }
    final message = purpose == HwSignPurpose.mfaStart
        ? hwMfaStartMessage(locationId, devicePubkey, nonce, factsDigest)
        : hwConnectMessage(locationId, devicePubkey, nonce, factsDigest);
    final signed = await signPayload(instanceUuid, message);
    return HardwareKeySignature(
      keyFingerprint: signed.fingerprint,
      timestamp: 0,
      nonce: nonce,
      signature: signed.signature,
    );
  }

  Future<String?> _readRegisteredFingerprint(String instanceUuid) async {
    if (_memoryRegistered[instanceUuid] case final fp?) return fp;
    try {
      final prefs = await SharedPreferences.getInstance();
      final fp = prefs.getString('$_sharedPrefPrefix$instanceUuid');
      if (fp != null && fp.isNotEmpty) {
        _memoryRegistered[instanceUuid] = fp;
        return fp;
      }
    } catch (_) {}
    return null;
  }

  Future<void> _writeRegisteredFingerprint(
    String instanceUuid,
    String fingerprint,
  ) async {
    _memoryRegistered[instanceUuid] = fingerprint;
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString('$_sharedPrefPrefix$instanceUuid', fingerprint);
    } catch (_) {}
  }

  /// Ensures this device's hardware key for [instanceUuid] is registered on Core
  /// via Edge. Best-effort: returns the registered fingerprint, or null on
  /// unsupported servers, conflicts and errors, without throwing.
  ///
  /// The key is generated here, after Core issued the registration challenge,
  /// with that challenge as the attestation challenge (Android), replacing any
  /// key Core does not hold, so the attestation chain Core receives is fresh
  /// and complete. When Core already holds a key and this device has one but
  /// lost its record, possession is proven with a rotation from the key to
  /// itself ([requestSignChallenge], [rotateKey]).
  Future<String?> ensureRegistered({
    required Uri proxyUrl,
    required String instanceUuid,
    required String devicePubkey,
    required String token,
    required Future<String> Function(Uri url, {required String pubkey, required String token})
    requestChallenge,
    required Future<String?> Function(Uri url, Map<String, dynamic> body)
    registerKey,
    SignChallengeRequester? requestSignChallenge,
    Future<String?> Function(Uri url, Map<String, dynamic> body)? rotateKey,
  }) async {
    if (token.isEmpty || devicePubkey.isEmpty || instanceUuid.isEmpty) {
      return null;
    }
    try {
      final existing = await _platform.keyInfo(instanceUuid);
      final cached = await _readRegisteredFingerprint(instanceUuid);
      if (existing != null && cached == existing.fingerprint) {
        return cached;
      }

      final String challengeNonce;
      try {
        challengeNonce = await requestChallenge(
          proxyUrl,
          pubkey: devicePubkey,
          token: token,
        );
      } on HardwareKeyConflictException {
        if (existing == null || requestSignChallenge == null || rotateKey == null) {
          return null;
        }
        return await _confirmRegistered(
          proxyUrl: proxyUrl,
          instanceUuid: instanceUuid,
          devicePubkey: devicePubkey,
          token: token,
          key: existing,
          requestSignChallenge: requestSignChallenge,
          rotateKey: rotateKey,
        );
      }
      if (!isServerNonce(challengeNonce)) return null;

      // Core holds no key for this device: a fresh key bound to Core's
      // challenge replaces any earlier unregistered (or unattested) key.
      final key = await _platform.ensureKey(
        instanceUuid,
        attestationChallenge: challengeNonce,
        forceNew: true,
      );
      final proof = hwRegisterMessage(
        devicePubkey,
        challengeNonce,
        key.backing,
        key.fingerprint,
      );
      final sig = await _platform.sign(instanceUuid, proof);
      final body = <String, dynamic>{
        'pubkey': devicePubkey,
        'token': token,
        'nonce': challengeNonce,
        'public_key_spki_b64': key.publicKeySpkiB64,
        'backing': key.backing.wire,
        'proof_signature': sig,
        if (key.attestation != null) 'attestation': key.attestation!.toJson(),
      };
      final registeredFp = await registerKey(proxyUrl, body);
      if (registeredFp != null &&
          registeredFp.isNotEmpty &&
          registeredFp != key.fingerprint) {
        return null;
      }
      await _writeRegisteredFingerprint(instanceUuid, key.fingerprint);
      return key.fingerprint;
    } catch (_) {
      return null;
    }
  }

  Future<String?> _confirmRegistered({
    required Uri proxyUrl,
    required String instanceUuid,
    required String devicePubkey,
    required String token,
    required HardwareKeyPublic key,
    required SignChallengeRequester requestSignChallenge,
    required Future<String?> Function(Uri url, Map<String, dynamic> body)
    rotateKey,
  }) async {
    final nonce = await requestSignChallenge(
      proxyUrl,
      pubkey: devicePubkey,
      token: token,
      locationId: 0,
      purpose: HwSignPurpose.keyRotate,
    );
    if (!isServerNonce(nonce)) return null;
    final oldSig = await _platform.sign(
      instanceUuid,
      hwRotateMessage(
        devicePubkey,
        nonce,
        key.fingerprint,
        key.fingerprint,
        key.backing,
      ),
    );
    final proof = await _platform.sign(
      instanceUuid,
      hwRegisterMessage(devicePubkey, nonce, key.backing, key.fingerprint),
    );
    final fp = await rotateKey(proxyUrl, {
      'pubkey': devicePubkey,
      'token': token,
      'nonce': nonce,
      'public_key_spki_b64': key.publicKeySpkiB64,
      'backing': key.backing.wire,
      'proof_signature': proof,
      'old_key_signature': oldSig,
    });
    if (fp != key.fingerprint) return null;
    await _writeRegisteredFingerprint(instanceUuid, fp!);
    return fp;
  }
}

final hardwareKeyClient = HardwareKeyClient();
