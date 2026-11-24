// XGuard Wave B: hardware-bound ECDSA P-256 device identity for mobile.
//
// Keys live inside Android StrongBox/TEE or iOS Secure Enclave (with Keychain
// fallback) behind `local.xguard.mobile/hwkey`. The native layer refuses to sign
// any payload outside the four domain-separated XGuard prefixes.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:mobile/data/posture/posture.dart';
import 'package:shared_preferences/shared_preferences.dart';

const int hwKeyMaxSigningPayloadBytes = 4096;

const List<String> hwKeyAllowedPrefixes = [
  'xguard-hwkey-register-v1\n',
  'xguard-posture-report-v1\n',
  'xguard-posture-connect-v1\n',
  'xguard-mfa-start-v1\n',
];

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
    final chainRaw = raw['certificateChainB64'];
    if (format is! String || format.isEmpty || chainRaw is! List) return null;
    final chain = chainRaw.whereType<String>().toList(growable: false);
    if (chain.isEmpty) return null;
    final obj = raw['attestationObjectB64'];
    return HardwareKeyAttestation(
      format: format,
      certificateChainB64: chain,
      attestationObjectB64: obj is String && obj.isNotEmpty ? obj : null,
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
  int timestamp,
  String nonce,
  String factsDigest,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-posture-connect-v1\n$locationId\n$devicePubkey\n$timestamp\n$nonce\n$factsDigest',
  ),
);

Uint8List hwMfaStartMessage(
  int locationId,
  String devicePubkey,
  int timestamp,
  String nonce,
  String factsDigest,
) => Uint8List.fromList(
  utf8.encode(
    'xguard-mfa-start-v1\n$locationId\n$devicePubkey\n$timestamp\n$nonce\n$factsDigest',
  ),
);

String randomHwClientNonce([Random? random]) {
  final rng = random ?? Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 32; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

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
  if (facts.mdmEnrolled case final v?) _writeBoolField(out, 22, v);
  if (facts.developerOptionsEnabled case final v?) _writeBoolField(out, 28, v);
  if (facts.adbEnabled case final v?) _writeBoolField(out, 29, v);

  return sha256.convert(out.toBytes()).toString();
}

/// Platform delegate for `local.xguard.mobile/hwkey` (injectable in unit tests).
abstract class HardwareKeyPlatform {
  Future<HardwareKeyPublic> ensureKey(
    String instanceId, {
    String? attestationChallenge,
  });

  Future<String> sign(String instanceId, Uint8List payload);
}

class MethodChannelHardwareKeyPlatform implements HardwareKeyPlatform {
  static const _channel = MethodChannel('local.xguard.mobile/hwkey');

  const MethodChannelHardwareKeyPlatform();

  @override
  Future<HardwareKeyPublic> ensureKey(
    String instanceId, {
    String? attestationChallenge,
  }) async {
    final res = await _channel.invokeMapMethod<String, dynamic>('ensureKey', {
      'instanceId': instanceId,
      'attestationChallenge': ?attestationChallenge,
    });
    if (res == null) {
      throw PlatformException(
        code: 'HWKEY_NULL',
        message: 'ensureKey returned null',
      );
    }
    final spkiB64 = res['publicKeySpkiB64'] as String? ?? '';
    final spki = Uint8List.fromList(base64Decode(spkiB64));
    return HardwareKeyPublic(
      spkiDer: spki,
      publicKeySpkiB64: spkiB64,
      backing: HardwareKeyBacking.parse(res['backing']),
      attestation: HardwareKeyAttestation.fromMap(res['attestation']),
    );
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

  Future<HardwareKeyPublic> ensureKey(
    String instanceId, {
    String? attestationChallenge,
  }) => _platform.ensureKey(
    instanceId,
    attestationChallenge: attestationChallenge,
  );

  Future<({String signature, String fingerprint})> signPayload(
    String instanceId,
    Uint8List payload,
  ) async {
    if (!isAllowedHwKeyPayload(payload)) {
      throw ArgumentError('Payload lacks an allowed XGuard signing prefix');
    }
    final key = await _platform.ensureKey(instanceId);
    final signature = await _platform.sign(instanceId, payload);
    return (signature: signature, fingerprint: key.fingerprint);
  }

  Future<HardwareKeySignature> signConnectOrMfa(
    String instanceId,
    Uint8List Function(int timestamp, String nonce) buildMessage, {
    DateTime? now,
    Random? random,
  }) async {
    final ts = (now ?? DateTime.now()).toUtc().millisecondsSinceEpoch ~/ 1000;
    final nonce = randomHwClientNonce(random);
    final payload = buildMessage(ts, nonce);
    final signed = await signPayload(instanceId, payload);
    return HardwareKeySignature(
      keyFingerprint: signed.fingerprint,
      timestamp: ts,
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
  /// via Edge (`key/challenge` + `key/register`). Best-effort: returns the active
  /// fingerprint or null on unsupported servers / missing secrets without throwing.
  Future<String?> ensureRegistered({
    required Uri proxyUrl,
    required String instanceUuid,
    required String devicePubkey,
    required String token,
    required Future<String> Function(Uri url, {required String pubkey, required String token})
    requestChallenge,
    required Future<String?> Function(Uri url, Map<String, dynamic> body)
    registerKey,
  }) async {
    if (token.isEmpty || devicePubkey.isEmpty || instanceUuid.isEmpty) {
      return null;
    }
    try {
      final keyWithoutAttestation = await ensureKey(instanceUuid);
      final cached = await _readRegisteredFingerprint(instanceUuid);
      if (cached == keyWithoutAttestation.fingerprint) {
        return cached;
      }

      final challengeNonce = await requestChallenge(
        proxyUrl,
        pubkey: devicePubkey,
        token: token,
      );
      final key = await ensureKey(
        instanceUuid,
        attestationChallenge: challengeNonce,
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
      final resolvedFp = (registeredFp == null || registeredFp.isEmpty)
          ? key.fingerprint
          : registeredFp;
      await _writeRegisteredFingerprint(instanceUuid, resolvedFp);
      return resolvedFp;
    } catch (_) {
      return null;
    }
  }
}

final hardwareKeyClient = HardwareKeyClient();
