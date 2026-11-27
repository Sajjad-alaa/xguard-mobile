import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/data/db/enums.dart';
import 'package:mobile/data/posture/hwkey.dart';
import 'package:mobile/data/posture/monitor.dart';
import 'package:mobile/data/posture/posture.dart';
import 'package:mobile/data/proxy/mfa.dart';
import 'package:mobile/data/proxy/mfa_flow.dart';

class _FakeHwKeyPlatform implements HardwareKeyPlatform {
  final HardwareKeyBacking backing;
  final List<String> seenPayloads = [];
  int ensureCalls = 0;
  int keyGeneration = 0;
  bool hasKey = false;
  Uint8List spkiDer;

  _FakeHwKeyPlatform({this.backing = HardwareKeyBacking.strongbox})
    : spkiDer = _makeSpki(0x11);

  static Uint8List _makeSpki(int fill) => Uint8List.fromList([
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00, 0x04, ...List<int>.filled(64, fill),
  ]);

  @override
  Future<HardwareKeyPublic?> keyInfo(String instanceId) async {
    if (!hasKey) return null;
    return HardwareKeyPublic(
      spkiDer: spkiDer,
      publicKeySpkiB64: base64Encode(spkiDer),
      backing: backing,
    );
  }

  @override
  Future<HardwareKeyPublic> ensureKey(
    String instanceId, {
    String? attestationChallenge,
    bool forceNew = false,
  }) async {
    ensureCalls++;
    if (forceNew || !hasKey) {
      keyGeneration++;
      spkiDer = _makeSpki(0x10 + keyGeneration);
      hasKey = true;
    }
    return HardwareKeyPublic(
      spkiDer: spkiDer,
      publicKeySpkiB64: base64Encode(spkiDer),
      backing: backing,
      attestation: attestationChallenge == null
          ? null
          : const HardwareKeyAttestation(
              format: 'android_key_attestation',
              certificateChainB64: ['bGVhZg==', 'cm9vdA=='],
            ),
    );
  }

  @override
  Future<String> sign(String instanceId, Uint8List payload) async {
    if (!hasKey) throw StateError('Hardware key missing');
    seenPayloads.add(utf8.decode(payload));
    return base64Encode(utf8.encode('sig:${seenPayloads.length}'));
  }
}

class _FakeReportTransport implements PostureReportTransport {
  String? lastSig;
  String? lastFp;

  @override
  Future<PostureChallenge> postureChallenge(PostureMonitorTarget target) async =>
      const PostureChallenge(
        nonce: 'nonce-abc',
        intervalSecs: 1,
        jitterPercent: 0,
        fullReportRequired: true,
      );

  @override
  Future<PostureReportResult> postureReport(
    PostureMonitorTarget target, {
    required String nonce,
    required int sequence,
    required String clientVersion,
    DevicePostureFacts? facts,
    String digest = '',
    String? hardwareKeySignature,
    String? hardwareKeyFingerprint,
  }) async {
    lastSig = hardwareKeySignature;
    lastFp = hardwareKeyFingerprint;
    return const PostureReportResult(
      status: PostureReportStatus.compliant,
      digest: 'deadbeef',
      sessionEnded: true,
    );
  }
}

void main() {
  test('canonicalFactsDigest matches Core prost test vectors verbatim', () {
    const empty = DevicePostureFacts(
      os: PostureOs.unspecified,
      clientVersion: '',
      collectedAt: 0,
      factsRevision: 0,
    );
    expect(
      canonicalFactsDigest(empty),
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );

    const sample = DevicePostureFacts(
      os: PostureOs.linux,
      osVersion: '24.04',
      clientVersion: '2.4.0',
      diskEncrypted: true,
      collectedAt: 1790000000,
      factsRevision: 2,
    );
    expect(
      canonicalFactsDigest(sample),
      '863ce04224378872d845f02747c5a19444eafef67867883ff945f6c967dd1738',
    );
  });

  test('canonical signing messages match Core wire format', () {
    expect(
      utf8.decode(
        hwRegisterMessage(
          'wg-pub',
          'n-1',
          HardwareKeyBacking.secureEnclave,
          'fp-1',
        ),
      ),
      'xguard-hwkey-register-v1\nwg-pub\nn-1\nsecure_enclave\nfp-1',
    );
    expect(
      utf8.decode(hwReportMessage(3, 'wg-pub', 'n-2', 7, 'dig-2')),
      'xguard-posture-report-v1\n3\nwg-pub\nn-2\n7\ndig-2',
    );
    expect(
      utf8.decode(hwConnectMessage(4, 'wg-pub', 'n-3', 'dig-3')),
      'xguard-posture-connect-v2\n4\nwg-pub\nn-3\ndig-3',
    );
    expect(
      utf8.decode(hwMfaStartMessage(5, 'wg-pub', 'n-4', '')),
      'xguard-mfa-start-v2\n5\nwg-pub\nn-4\n',
    );
    expect(
      utf8.decode(
        hwRotateMessage(
          'wg-pub',
          'n-5',
          'old-fp',
          'new-fp',
          HardwareKeyBacking.tpm,
        ),
      ),
      'xguard-hwkey-rotate-v1\nwg-pub\nn-5\nold-fp\nnew-fp\ntpm',
    );
  });

  test('HardwareKeyClient enforces prefix allowlist and signs allowed messages', () async {
    final platform = _FakeHwKeyPlatform();
    final client = HardwareKeyClient(platform: platform);

    await expectLater(
      client.signPayload(
        'inst-1',
        Uint8List.fromList(utf8.encode('arbitrary-payload\nfoo')),
      ),
      throwsArgumentError,
    );

    // signPayload never creates a missing key.
    await expectLater(
      client.signPayload(
        'inst-1',
        hwReportMessage(1, 'pk', 'nonce', 1, 'digest'),
      ),
      throwsStateError,
    );
    expect(platform.ensureCalls, 0);

    await platform.ensureKey('inst-1');
    final signed = await client.signPayload(
      'inst-1',
      hwReportMessage(1, 'pk', 'nonce', 1, 'digest'),
    );
    expect(signed.fingerprint, spkiFingerprint(platform.spkiDer));
    expect(platform.seenPayloads, ['xguard-posture-report-v1\n1\npk\nnonce\n1\ndigest']);
  });

  test('ensureRegistered challenges, creates fresh key, signs proof, and caches', () async {
    final platform = _FakeHwKeyPlatform(backing: HardwareKeyBacking.tee);
    final client = HardwareKeyClient(platform: platform);
    Map<String, dynamic>? registeredBody;
    var challengeCalls = 0;

    final nonce1 = 'a' * 64;
    final connNonce = 'b' * 64;

    final fp1 = await client.ensureRegistered(
      proxyUrl: Uri.parse('https://edge.example.com'),
      instanceUuid: 'inst-uuid-1',
      devicePubkey: 'wg-pub',
      token: 'poll-tok',
      requestChallenge: (url, {required pubkey, required token}) async {
        challengeCalls++;
        expect(pubkey, 'wg-pub');
        expect(token, 'poll-tok');
        return nonce1;
      },
      registerKey: (url, body) async {
        registeredBody = body;
        return spkiFingerprint(platform.spkiDer);
      },
    );

    expect(fp1, spkiFingerprint(platform.spkiDer));
    expect(challengeCalls, 1);
    expect(platform.ensureCalls, 1);
    expect(registeredBody?['nonce'], nonce1);
    expect(registeredBody?['backing'], HardwareKeyBacking.tee.wire);
    expect(registeredBody?['attestation']['format'], 'android_key_attestation');
    expect(platform.seenPayloads.single, contains('\ntee\n'));

    // Cached on second invocation -> no redundant challenge.
    final fp2 = await client.ensureRegistered(
      proxyUrl: Uri.parse('https://edge.example.com'),
      instanceUuid: 'inst-uuid-1',
      devicePubkey: 'wg-pub',
      token: 'poll-tok',
      requestChallenge: (_, {required pubkey, required token}) async {
        challengeCalls++;
        return 'unexpected';
      },
      registerKey: (_, _) async => null,
    );
    expect(fp2, fp1);
    expect(challengeCalls, 1);

    // signStart signs connect and MFA start using server-issued challenges.
    final connectSig = await client.signStart(
      proxyUrl: Uri.parse('https://edge.example.com'),
      instanceUuid: 'inst-uuid-1',
      devicePubkey: 'wg-pub',
      token: 'poll-tok',
      locationId: 7,
      purpose: HwSignPurpose.postureConnect,
      factsDigest: 'dig-7',
      requestSignChallenge: (url, {required pubkey, required token, required locationId, required purpose}) async {
        expect(locationId, 7);
        expect(purpose, HwSignPurpose.postureConnect);
        return connNonce;
      },
    );
    expect(connectSig?.keyFingerprint, fp1);
    expect(connectSig?.nonce, connNonce);
    expect(
      platform.seenPayloads.last,
      'xguard-posture-connect-v2\n7\nwg-pub\n$connNonce\ndig-7',
    );
  });

  test('ensureRegistered confirms existing key via self-rotation on 409 conflict', () async {
    final platform = _FakeHwKeyPlatform(backing: HardwareKeyBacking.secureEnclave);
    await platform.ensureKey('inst-conflict');
    final expectedFp = spkiFingerprint(platform.spkiDer);
    final client = HardwareKeyClient(platform: platform);
    final rotNonce = 'c' * 64;
    Map<String, dynamic>? rotateBody;

    final fp = await client.ensureRegistered(
      proxyUrl: Uri.parse('https://edge.example.com'),
      instanceUuid: 'inst-conflict',
      devicePubkey: 'wg-pub',
      token: 'poll-tok',
      requestChallenge: (_, {required pubkey, required token}) async {
        throw const HardwareKeyConflictException();
      },
      registerKey: (_, _) async => null,
      requestSignChallenge: (_, {required pubkey, required token, required locationId, required purpose}) async {
        expect(locationId, 0);
        expect(purpose, HwSignPurpose.keyRotate);
        return rotNonce;
      },
      rotateKey: (_, body) async {
        rotateBody = body;
        return expectedFp;
      },
    );

    expect(fp, expectedFp);
    expect(rotateBody?['nonce'], rotNonce);
    expect(rotateBody?['old_key_signature'], isNotEmpty);
    expect(rotateBody?['proof_signature'], isNotEmpty);
  });

  test('MFA start requests omit hardware_signature when null and include it when set', () {
    const bare = StartMfaRequest(
      pubkey: 'pk',
      locationId: 1,
      method: MfaMethod.totp,
    );
    expect(bare.toJson().containsKey('hardware_signature'), isFalse);

    const sig = HardwareKeySignature(
      keyFingerprint: 'fp',
      timestamp: 123,
      nonce: 'nn',
      signature: 'ss',
    );
    const signedLegacy = StartMfaRequest(
      pubkey: 'pk',
      locationId: 1,
      method: MfaMethod.totp,
      hardwareSignature: sig,
    );
    expect(signedLegacy.toJson()['hardware_signature'], {
      'key_fingerprint': 'fp',
      'timestamp': 123,
      'nonce': 'nn',
      'signature': 'ss',
    });

    const signedFlow = MfaFlowStartRequest(
      locationId: 1,
      pubkey: 'pk',
      selectedMethods: [MfaMethod.totp],
      hardwareSignature: sig,
    );
    expect(signedFlow.toJson()['hardware_signature']['signature'], 'ss');
  });

  test('PostureMonitor attaches hardwareKeySignature and fingerprint when configured', () async {
    final platform = _FakeHwKeyPlatform();
    await platform.ensureKey('inst-mon');
    final hwKey = HardwareKeyClient(platform: platform);
    final transport = _FakeReportTransport();
    final monitor = PostureMonitor(
      target: PostureMonitorTarget(
        instanceId: 'inst-mon',
        proxyUrl: Uri.parse('https://edge.example.com'),
        locationId: 9,
        locationName: 'Office',
        pubkey: 'wg-pub',
        token: 'tok',
      ),
      transport: transport,
      collect: () async => const DevicePostureFacts(
        os: PostureOs.android,
        clientVersion: '2.2.0',
        collectedAt: 1790000000,
      ),
      hwKey: hwKey,
    );

    await monitor.run();

    expect(transport.lastFp, spkiFingerprint(platform.spkiDer));
    expect(transport.lastSig, isNotEmpty);
    expect(platform.seenPayloads.single, startsWith('xguard-posture-report-v1\n9\nwg-pub\nnonce-abc\n1\n'));
  });

  test('canonicalFactsDigest encodes revision 4 custom checks, catalog, and Windows AV fields deterministically', () {
    const base = DevicePostureFacts(
      os: PostureOs.android,
      osVersion: '15',
      clientVersion: '2.4.0',
      diskEncrypted: true,
      collectedAt: 1790000000,
      factsRevision: 4,
    );
    final withRev4 = DevicePostureFacts(
      os: PostureOs.android,
      osVersion: '15',
      clientVersion: '2.4.0',
      diskEncrypted: true,
      collectedAt: 1790000000,
      factsRevision: 4,
      edrAgents: [
        PostureEdrAgent(
          id: 'crowdstrike_falcon',
          running: true,
          vendorSigned: true,
          signer: 'CrowdStrike, Inc.',
        ),
      ],
      customCheckResults: [
        PostureCustomCheckResult(
          id: 'cc_bd',
          outcome: PostureCheckOutcome.trueOutcome,
          matchedDetail: '3.5.1',
        ),
      ],
      windowsAvProducts: [
        PostureWindowsAvStatus(
          productName: 'Microsoft Defender',
          productState: 397568,
          enabled: true,
          definitionsUpToDate: true,
          realtimeProtectionEnabled: true,
          signatureAgeDays: 1,
        ),
      ],
      catalogVersion: '2026.11.1',
      avSignatureAgeDays: 1,
      catalogDigest: 'e' * 64,
    );
    final withOtherDigest = DevicePostureFacts(
      os: PostureOs.android,
      osVersion: '15',
      clientVersion: '2.4.0',
      diskEncrypted: true,
      collectedAt: 1790000000,
      factsRevision: 4,
      catalogVersion: '2026.11.1',
      avSignatureAgeDays: 1,
      catalogDigest: 'f' * 64,
    );
    const withOtherCatalog = DevicePostureFacts(
      os: PostureOs.android,
      osVersion: '15',
      clientVersion: '2.4.0',
      diskEncrypted: true,
      collectedAt: 1790000000,
      factsRevision: 4,
      catalogVersion: '2026.12.0',
    );
    const withOtherSigAge = DevicePostureFacts(
      os: PostureOs.android,
      osVersion: '15',
      clientVersion: '2.4.0',
      diskEncrypted: true,
      collectedAt: 1790000000,
      factsRevision: 4,
      avSignatureAgeDays: 7,
    );

    final baseDigest = canonicalFactsDigest(base);
    final rev4Digest = canonicalFactsDigest(withRev4);
    expect(rev4Digest.length, 64);
    expect(rev4Digest, canonicalFactsDigest(withRev4));
    expect(rev4Digest, isNot(baseDigest));
    expect(canonicalFactsDigest(withOtherCatalog), isNot(baseDigest));
    expect(canonicalFactsDigest(withOtherSigAge), isNot(baseDigest));
    expect(canonicalFactsDigest(withOtherDigest), isNot(rev4Digest));
  });

  test('HardwareKeyAttestation.fromMap parses Apple App Attest with empty certificateChainB64', () {
    final apple = HardwareKeyAttestation.fromMap({
      'format': 'apple_app_attest',
      'certificateChainB64': <String>[],
      'attestationObjectB64': 'o2NmbXRvYXBwbGUtYXBwYXR0ZXN0',
    });
    expect(apple, isNotNull);
    expect(apple!.format, 'apple_app_attest');
    expect(apple.certificateChainB64, isEmpty);
    expect(apple.attestationObjectB64, 'o2NmbXRvYXBwbGUtYXBwYXR0ZXN0');
    expect(apple.toJson(), {
      'format': 'apple_app_attest',
      'certificate_chain_b64': <String>[],
      'attestation_object_b64': 'o2NmbXRvYXBwbGUtYXBwYXR0ZXN0',
    });

    // Rejects missing object AND empty chain.
    expect(
      HardwareKeyAttestation.fromMap({
        'format': 'apple_app_attest',
        'certificateChainB64': <String>[],
      }),
      isNull,
    );
  });
}
