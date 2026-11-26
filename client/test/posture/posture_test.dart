import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/data/db/enums.dart';
import 'package:mobile/data/mfa/mfa_flow.dart';
import 'package:mobile/data/mfa/mfa_transport.dart';
import 'package:mobile/data/posture/collect.dart';
import 'package:mobile/data/posture/posture.dart';
import 'package:mobile/data/proxy/mfa.dart';
import 'package:mobile/data/proxy/mfa_flow.dart' as wire;
import 'package:mobile/open/api.dart';
import 'package:mobile/utils/error_handler.dart';

class _RecordingAdapter implements HttpClientAdapter {
  final requests = <RequestOptions>[];
  final bodies = <String>[];
  int statusCode = 200;
  String responseBody = '{}';

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    requests.add(options);
    bodies.add(
      requestStream == null
          ? ''
          : utf8.decode(await requestStream.expand((chunk) => chunk).toList()),
    );
    return ResponseBody.fromString(
      responseBody,
      statusCode,
      headers: {
        Headers.contentTypeHeader: [Headers.jsonContentType],
      },
    );
  }

  @override
  void close({bool force = false}) {}
}

void main() {
  group('normalizeOsVersion', () {
    test('keeps 1 to 4 dotted numeric parts and strips suffixes', () {
      expect(normalizeOsVersion('14'), '14');
      expect(normalizeOsVersion('17.5.1'), '17.5.1');
      expect(normalizeOsVersion('1.2.3.4'), '1.2.3.4');
      expect(normalizeOsVersion('1.2.3.4.5'), '1.2.3.4');
      expect(normalizeOsVersion('  15.0.0 (beta) '), '15.0.0');
    });

    test('rejects missing, non-numeric, or oversized versions', () {
      expect(normalizeOsVersion(null), isNull);
      expect(normalizeOsVersion(''), isNull);
      expect(normalizeOsVersion('   '), isNull);
      expect(normalizeOsVersion('Android 14'), isNull);
      expect(normalizeOsVersion('123456.1'), isNull);
    });
  });

  group('normalizePatchDate', () {
    test('accepts valid YYYY-MM-DD dates from year 2000 onwards', () {
      expect(normalizePatchDate('2026-11-01'), '2026-11-01');
      expect(normalizePatchDate(' 2024-02-29 '), '2024-02-29');
      expect(normalizePatchDate('2000-01-01'), '2000-01-01');
    });

    test('rejects invalid calendar dates, wrong formats, and old years', () {
      expect(normalizePatchDate(null), isNull);
      expect(normalizePatchDate(''), isNull);
      expect(normalizePatchDate('2026-02-30'), isNull);
      expect(normalizePatchDate('2025-13-01'), isNull);
      expect(normalizePatchDate('2025-02-29'), isNull);
      expect(normalizePatchDate('1999-12-31'), isNull);
      expect(normalizePatchDate('2026/11/01'), isNull);
    });
  });

  group('diskEncryptedFrom', () {
    test('maps Android encryption statuses and leaves unknown null', () {
      bool? status(int? code) => diskEncryptedFrom(
        PostureProbes(
          os: PostureOs.android,
          androidEncryptionStatus: code,
        ),
      );

      expect(status(AndroidEncryptionStatus.active), isTrue);
      expect(status(AndroidEncryptionStatus.activePerUser), isTrue);
      expect(status(AndroidEncryptionStatus.unsupported), isFalse);
      expect(status(AndroidEncryptionStatus.inactive), isFalse);
      expect(status(AndroidEncryptionStatus.activeDefaultKey), isFalse);
      expect(status(AndroidEncryptionStatus.activating), isNull);
      expect(status(99), isNull);
      expect(status(null), isNull);
    });

    test('Android storage without a secure lock screen is not encrypted', () {
      bool? status(int code, bool? secure) => diskEncryptedFrom(
        PostureProbes(
          os: PostureOs.android,
          androidEncryptionStatus: code,
          deviceSecure: secure,
        ),
      );

      // File-based encryption reports "per user" even without a credential.
      expect(status(AndroidEncryptionStatus.activePerUser, false), isFalse);
      expect(status(AndroidEncryptionStatus.active, false), isFalse);
      expect(status(AndroidEncryptionStatus.activePerUser, true), isTrue);
      // Unknown lock state keeps the platform's answer.
      expect(status(AndroidEncryptionStatus.activePerUser, null), isTrue);
      expect(status(AndroidEncryptionStatus.inactive, true), isFalse);
    });

    test('maps iOS encryption from device passcode presence', () {
      expect(
        diskEncryptedFrom(
          const PostureProbes(os: PostureOs.ios, deviceSecure: true),
        ),
        isTrue,
      );
      expect(
        diskEncryptedFrom(
          const PostureProbes(os: PostureOs.ios, deviceSecure: false),
        ),
        isFalse,
      );
      expect(
        diskEncryptedFrom(const PostureProbes(os: PostureOs.ios)),
        isNull,
      );
    });

    test('returns null for unspecified or desktop OS probes', () {
      expect(
        diskEncryptedFrom(
          const PostureProbes(
            os: PostureOs.unspecified,
            deviceSecure: true,
            androidEncryptionStatus: AndroidEncryptionStatus.active,
          ),
        ),
        isNull,
      );
    });
  });

  group('buildPostureFacts', () {
    test('builds Android JSON and omits missing and desktop-only facts', () {
      final facts = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.android,
          osVersion: '15 (AP3A)',
          clientVersion: '2.2.0',
          deviceSecure: true,
          androidEncryptionStatus: AndroidEncryptionStatus.activePerUser,
          androidSecurityPatch: '2026-10-05',
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      );
      final json = facts.toJson();

      expect(json, {
        'os': PostureOs.android.wire,
        'client_version': '2.2.0',
        'collected_at': 1795341600,
        'facts_revision': 4,
        'os_version': '15',
        'os_name': 'Android 15',
        'disk_encrypted': true,
        'screen_lock_enabled': true,
        'security_patch_date': '2026-10-05',
      });
      expect(json.containsKey('device_integrity'), isFalse);
      expect(json.containsKey('kernel_version'), isFalse);
      expect(json.containsKey('firewall_enabled'), isFalse);
      expect(json.containsKey('antivirus_enabled'), isFalse);
      expect(json.containsKey('security_update_age_days'), isFalse);
    });

    test('builds iOS JSON with passcode and data protection', () {
      final secure = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.ios,
          osVersion: '18.1.1',
          clientVersion: '2.3.1',
          deviceSecure: true,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      ).toJson();
      expect(secure['screen_lock_enabled'], isTrue);
      expect(secure['disk_encrypted'], isTrue);
      expect(secure['facts_revision'], postureFactsRevision);
      // iOS cannot report update age, firewall, antivirus or domain.
      for (final key in [
        'security_update_age_days',
        'security_patch_date',
        'firewall_enabled',
        'antivirus_enabled',
        'domain_joined',
        'device_integrity',
      ]) {
        expect(secure.containsKey(key), isFalse, reason: key);
      }

      final open = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.ios,
          clientVersion: '2.3.1',
          deviceSecure: false,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      ).toJson();
      expect(open['screen_lock_enabled'], isFalse);
      expect(open['disk_encrypted'], isFalse);
    });

    test('Android without a lock screen reports both checks as failing', () {
      final json = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.android,
          osVersion: '14',
          clientVersion: '2.3.1',
          deviceSecure: false,
          androidEncryptionStatus: AndroidEncryptionStatus.activePerUser,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      ).toJson();
      expect(json['screen_lock_enabled'], isFalse);
      expect(json['disk_encrypted'], isFalse);
    });

    test('builds iOS JSON without Android security patch and omits nulls', () {
      final facts = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.ios,
          osVersion: 'invalid',
          clientVersion: null,
          deviceSecure: null,
          androidSecurityPatch: '2026-10-05',
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      );
      final json = facts.toJson();

      expect(json, {
        'os': PostureOs.ios.wire,
        'client_version': '0.0.0',
        'collected_at': 1795341600,
        'facts_revision': 4,
        'os_name': 'iOS',
      });
      expect(json.containsKey('os_version'), isFalse);
      expect(json.containsKey('disk_encrypted'), isFalse);
      expect(json.containsKey('screen_lock_enabled'), isFalse);
      expect(json.containsKey('security_patch_date'), isFalse);
    });

    test('reports Android management, developer options and USB debugging', () {
      final json = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.android,
          clientVersion: '2.4.0',
          managed: true,
          developerOptions: true,
          adb: false,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      ).toJson();
      expect(json['facts_revision'], 4);
      expect(json['mdm_enrolled'], isTrue);
      expect(json['developer_options_enabled'], isTrue);
      expect(json['adb_enabled'], isFalse);

      // Unknown probes are left out, so Core reports them as undetermined.
      final unknown = buildPostureFacts(
        const PostureProbes(os: PostureOs.android, clientVersion: '2.4.0'),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      ).toJson();
      for (final key in [
        'mdm_enrolled',
        'developer_options_enabled',
        'adb_enabled',
      ]) {
        expect(unknown.containsKey(key), isFalse, reason: key);
      }
    });

    test(
      'reports iOS managed app configuration but never developer options',
      () {
        final json = buildPostureFacts(
          const PostureProbes(
            os: PostureOs.ios,
            clientVersion: '2.4.0',
            managed: false,
            developerOptions: true,
            adb: true,
          ),
          DateTime.utc(2026, 11, 22, 10, 0, 0),
        ).toJson();
        expect(json['mdm_enrolled'], isFalse);
        expect(json.containsKey('developer_options_enabled'), isFalse);
        expect(json.containsKey('adb_enabled'), isFalse);
        // Desktop-only probes are never sent from a phone.
        for (final key in [
          'edr_agents',
          'forbidden_processes',
          'trusted_roots_present',
          'client_integrity_ok',
          'ip_forwarding_enabled',
          'domain_name',
        ]) {
          expect(json.containsKey(key), isFalse, reason: key);
        }
      },
    );

    test('strips control characters and caps long client versions', () {
      final longVersion = '1.\n${'2' * 200}';
      final facts = buildPostureFacts(
        PostureProbes(
          os: PostureOs.ios,
          osVersion: '18.1',
          clientVersion: longVersion,
          deviceSecure: false,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      );

      expect(facts.clientVersion.length, 128);
      expect(facts.clientVersion, isNot(contains('\n')));
    });
  });

  group('posture rejection and transport', () {
    test('parses posture_rejected code and older prefix format', () {
      expect(
        isPostureRejection(403, {'code': 'posture_rejected', 'error': 'x'}),
        isTrue,
      );
      expect(
        isPostureRejection(403, {
          'error': 'Device posture check failed: OS too old; screen lock off',
        }),
        isTrue,
      );
      expect(
        isPostureRejection(403, {'error': 'Policy denied'}),
        isFalse,
      );
      expect(
        isPostureRejection(401, {'code': 'posture_rejected'}),
        isFalse,
      );

      expect(
        postureRejectionReasons({
          'error': 'Device posture check failed: OS too old\x07;  disk off ; ',
        }),
        'OS too old, disk off',
      );
    });

    test('caps very long rejection reasons and formats user message', () {
      final longError = 'Device posture check failed: ${'a' * 600}';
      final reasons = postureRejectionReasons({'error': longError});
      expect(reasons.length, 513);
      expect(reasons.endsWith('…'), isTrue);

      final ex = PostureRejectedException('screen lock required');
      expect(ErrorHandler.getHumanReadableError(ex), ex.userMessage);
    });

    test('postureConnect posts facts and handles posture_rejected', () async {
      final adapter = _RecordingAdapter();
      final dio = Dio(BaseOptions(responseType: ResponseType.json))
        ..httpClientAdapter = adapter;
      final api = ProxyApi.forTesting(dio);
      final facts = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.android,
          osVersion: '15',
          clientVersion: '2.2.0',
          deviceSecure: true,
          androidEncryptionStatus: AndroidEncryptionStatus.active,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      );

      adapter.responseBody = '{"preshared_key":"psk-123"}';
      final key = await api.postureConnect(
        Uri.parse('https://proxy.example/edge'),
        locationId: 11,
        pubkey: 'device-pubkey',
        token: 'poll-token',
        posture: facts,
      );

      expect(key, 'psk-123');
      expect(adapter.requests.single.uri.path, '/edge/api/v1/posture/connect');
      expect(adapter.requests.single.followRedirects, isFalse);
      expect(jsonDecode(adapter.bodies.single), {
        'location_id': 11,
        'pubkey': 'device-pubkey',
        'token': 'poll-token',
        'posture': facts.toJson(),
      });

      adapter.statusCode = 403;
      adapter.responseBody =
          '{"code":"posture_rejected","error":"Device posture check failed: disk encrypted; screen lock"}';
      await expectLater(
        () => api.postureConnect(
          Uri.parse('https://proxy.example/edge'),
          locationId: 11,
          pubkey: 'device-pubkey',
          token: 'poll-token',
          posture: facts,
        ),
        throwsA(
          isA<PostureRejectedException>().having(
            (e) => e.userMessage,
            'userMessage',
            contains('disk encrypted, screen lock'),
          ),
        ),
      );

      adapter.responseBody = '{"error":"Device disabled"}';
      await expectLater(
        () => api.postureConnect(
          Uri.parse('https://proxy.example/edge'),
          locationId: 11,
          pubkey: 'device-pubkey',
          token: 'poll-token',
          posture: facts,
        ),
        throwsA(
          isA<MfaRequestException>().having(
            (e) => e.failure,
            'failure',
            MfaRequestFailure.policyDenied,
          ),
        ),
      );
    });

    test('MFA start sends posture only when provided', () async {
      final adapter = _RecordingAdapter();
      final dio = Dio(BaseOptions(responseType: ResponseType.json))
        ..httpClientAdapter = adapter;
      final api = ProxyApi.forTesting(dio);
      final facts = buildPostureFacts(
        const PostureProbes(
          os: PostureOs.ios,
          osVersion: '18.2',
          clientVersion: '2.2.0',
          deviceSecure: true,
        ),
        DateTime.utc(2026, 11, 22, 10, 0, 0),
      );

      adapter.responseBody =
          '{"outcome":{"Accepted":{"token":"flow-token","first_step":{"step_attempt_id":"attempt-1"}}}}';
      final transport = MfaFlowProxyTransport(
        Uri.parse('https://proxy.example'),
        api: api,
      );
      final controller = MfaFlowController(
        transport: transport,
        plan: const [MfaMethod.totp],
        devicePubkey: 'device-pubkey',
        networkId: 11,
        posture: facts,
      );
      await controller.startStep();

      final sent = jsonDecode(adapter.bodies.single) as Map<String, dynamic>;
      expect(sent['posture'], facts.toJson());

      adapter.statusCode = 403;
      adapter.responseBody =
          '{"code":"posture_rejected","error":"Device posture check failed: OS version"}';
      await expectLater(
        () => api.startMfaFlow(
          Uri.parse('https://proxy.example'),
          wire.MfaFlowStartRequest(
            locationId: 11,
            pubkey: 'device-pubkey',
            selectedMethods: const [MfaMethod.totp],
            posture: facts,
          ),
        ),
        throwsA(
          isA<PostureRejectedException>().having(
            (e) => e.reasons,
            'reasons',
            'OS version',
          ),
        ),
      );
      await expectLater(
        () => api.finishMfaFlow(
          Uri.parse('https://proxy.example'),
          const wire.MfaFlowStepFinishRequest(
            token: 'flow-token',
            stepAttemptId: 'attempt-1',
          ),
        ),
        throwsA(
          isA<PostureRejectedException>().having(
            (e) => e.reasons,
            'reasons',
            'OS version',
          ),
        ),
      );
      await expectLater(
        () => api.finishMfa(
          Uri.parse('https://proxy.example'),
          const FinishMfaRequest(token: 'legacy-token'),
        ),
        throwsA(
          isA<PostureRejectedException>().having(
            (e) => e.reasons,
            'reasons',
            'OS version',
          ),
        ),
      );
    });
  });

  group('Stage 2 custom checks and version matching', () {
    test('postureFactsRevision is 4 and dottedVersionAtLeast compares segments', () {
      expect(postureFactsRevision, 4);
      expect(dottedVersionAtLeast('10.2.5', '10.2.4'), isTrue);
      expect(dottedVersionAtLeast('10.2', '10.2.0'), isTrue);
      expect(dottedVersionAtLeast('10.2.3-rc1', '10.2.3'), isTrue);
      expect(dottedVersionAtLeast('10.1.9', '10.2'), isFalse);
      expect(dottedVersionAtLeast('invalid', '10.0'), isNull);
    });

    test('computeCatalogDigest matches Core pinned vector and detects tampering', () {
      const acme = PostureCatalogProduct(
        id: 'acme_edr',
        name: 'Acme EDR',
        processNames: ['acmed', 'acme-agent', 'acmed'],
        serviceNames: ['AcmeSvc'],
        installPaths: [r'C:\Program Files\Acme'],
        bundleIds: ['com.acme.edr'],
        packageNames: ['com.acme.mobile'],
        windowsSigner: 'Acme Security Inc.',
        macosTeamId: 'TEAM123456',
        linuxPackages: ['acme-edr'],
      );
      expect(
        computeCatalogDigest([acme]),
        'cd06f58e89bffc7c5368e1804ed313aa9ed2b149d2fed26f6a9557f3816322df',
      );
      const tampered = PostureCatalogProduct(id: 'acme_edr', name: 'Acme EDR');
      expect(
        computeCatalogDigest([tampered]),
        isNot('cd06f58e89bffc7c5368e1804ed313aa9ed2b149d2fed26f6a9557f3816322df'),
      );
    });

    test('evaluateMobileCustomChecks binds canonicalProbeId, checks signing cert, strips matchedDetail, and rejects mismatches', () {
      PostureCustomCheck canonical(
        PostureCustomCheckKind kind, {
        String? name,
        String? minVersion,
        String? signer,
      }) {
        final draft = PostureCustomCheck(
          id: '',
          kind: kind,
          name: name,
          minVersion: minVersion,
          signer: signer,
        );
        return PostureCustomCheck(
          id: canonicalProbeId(draft)!,
          kind: kind,
          name: name,
          minVersion: minVersion,
          signer: signer,
        );
      }

      const certHex =
          'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const wrongHex =
          'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

      final bd = canonical(
        PostureCustomCheckKind.application,
        name: 'com.bitdefender.security',
        minVersion: '3.4.0',
        signer: 'sha256:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA',
      );
      final oldApp = canonical(
        PostureCustomCheckKind.application,
        name: 'com.crowdstrike.falcon',
        minVersion: '7.5.0',
      );
      final missing = canonical(
        PostureCustomCheckKind.application,
        name: 'com.sentinelone.agent',
      );
      final proc = canonical(
        PostureCustomCheckKind.process,
        name: 'falcon-sensor',
      );
      final badSigner = canonical(
        PostureCustomCheckKind.application,
        name: 'com.bitdefender.security',
        signer: wrongHex,
      );
      const spoofedId = PostureCustomCheck(
        id: 'cc_spoofed',
        kind: PostureCustomCheckKind.application,
        name: 'com.bitdefender.security',
      );

      final androidResults = evaluateMobileCustomChecks(
        os: PostureOs.android,
        checks: [bd, oldApp, missing, proc, badSigner, spoofedId],
        installedApps: const {
          'com.bitdefender.security': InstalledAppInfo(
            version: '3.5.1',
            signerDigests: [certHex],
          ),
          'com.crowdstrike.falcon': InstalledAppInfo(version: '7.4.9'),
        },
      );
      expect(androidResults.length, 6);
      expect(androidResults[0].id, bd.id);
      expect(androidResults[0].outcome, PostureCheckOutcome.trueOutcome);
      expect(androidResults[0].matchedDetail, isNull);
      expect(androidResults[1].id, oldApp.id);
      expect(androidResults[1].outcome, PostureCheckOutcome.falseOutcome);
      expect(androidResults[1].matchedDetail, isNull);
      expect(androidResults[2].id, missing.id);
      expect(androidResults[2].outcome, PostureCheckOutcome.falseOutcome);
      expect(androidResults[3].id, proc.id);
      expect(androidResults[3].outcome, PostureCheckOutcome.unknown);
      expect(androidResults[4].id, badSigner.id);
      expect(androidResults[4].outcome, PostureCheckOutcome.falseOutcome);
      expect(androidResults[5].id, 'cc_spoofed');
      expect(androidResults[5].outcome, PostureCheckOutcome.unknown);

      final missingCertResults = evaluateMobileCustomChecks(
        os: PostureOs.android,
        checks: [bd],
        installedApps: const {
          'com.bitdefender.security': InstalledAppInfo(version: '3.5.1'),
        },
      );
      expect(missingCertResults.single.outcome, PostureCheckOutcome.unknown);

      final iosResults = evaluateMobileCustomChecks(
        os: PostureOs.ios,
        checks: [bd, missing, proc],
        installedApps: const {
          'com.bitdefender.security': InstalledAppInfo(version: '3.5.1'),
        },
      );
      expect(
        iosResults.every((r) => r.outcome == PostureCheckOutcome.unknown),
        isTrue,
      );
    });
  });
}
