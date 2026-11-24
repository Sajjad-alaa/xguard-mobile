import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/data/posture/monitor.dart';
import 'package:mobile/data/posture/posture.dart';
import 'package:mobile/open/api.dart';

/// One scripted step: the answer to the next request.
typedef _Answer = Object Function();

class _FakeTransport implements PostureReportTransport {
  final List<_Answer> answers;
  final calls = <Map<String, Object?>>[];

  _FakeTransport(this.answers);

  Object _next() {
    if (answers.isEmpty) {
      return const PostureEdgeException(status: 401, message: 'script ended');
    }
    return answers.removeAt(0)();
  }

  @override
  Future<PostureChallenge> postureChallenge(PostureMonitorTarget target) async {
    calls.add({'path': 'challenge', 'token': target.token});
    final answer = _next();
    if (answer is PostureEdgeException) throw answer;
    return answer as PostureChallenge;
  }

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
    calls.add({
      'path': 'report',
      'nonce': nonce,
      'sequence': sequence,
      'client_version': clientVersion,
      'facts': facts?.toJson(),
      'digest': digest,
    });
    final answer = _next();
    if (answer is PostureEdgeException) throw answer;
    return answer as PostureReportResult;
  }
}

PostureChallenge _challenge(String nonce, {int last = 0, bool full = false}) =>
    PostureChallenge(
      nonce: nonce,
      intervalSecs: 0,
      jitterPercent: 0,
      fullReportRequired: full,
      lastSequence: last,
    );

final _target = PostureMonitorTarget(
  proxyUrl: Uri(),
  locationId: 3,
  locationName: 'Office',
  pubkey: 'device-public-key',
  token: 'polling-token',
);

var _encrypted = true;

Future<DevicePostureFacts> _facts() async => DevicePostureFacts(
  os: PostureOs.android,
  clientVersion: '2.4.0',
  collectedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
  diskEncrypted: _encrypted,
);

PostureMonitor _monitor(_FakeTransport transport) => PostureMonitor(
  target: _target,
  transport: transport,
  collect: _facts,
  retryDelay: Duration.zero,
  random: Random(1),
);

class _RecordingAdapter implements HttpClientAdapter {
  final requests = <RequestOptions>[];
  final bodies = <Map<String, dynamic>>[];
  int statusCode = 200;
  Object responseBody = {};

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    requests.add(options);
    final raw = requestStream == null
        ? '{}'
        : utf8.decode(await requestStream.expand((chunk) => chunk).toList());
    bodies.add(jsonDecode(raw) as Map<String, dynamic>);
    return ResponseBody.fromString(
      jsonEncode(responseBody),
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
  setUp(() => _encrypted = true);

  test('local digest ignores the collection time and sorts keys', () async {
    final a = await _facts();
    final b = DevicePostureFacts(
      os: PostureOs.android,
      clientVersion: '2.4.0',
      collectedAt: 1,
      diskEncrypted: true,
    );
    expect(localFactsDigest(a), localFactsDigest(b));
    expect(localFactsDigest(a), hasLength(64));
    _encrypted = false;
    expect(localFactsDigest(await _facts()), isNot(localFactsDigest(a)));
  });

  test('jitter stays within ten percent', () {
    final random = Random(7);
    for (var i = 0; i < 200; i++) {
      final wait = jittered(const Duration(minutes: 5), 10, random);
      expect(wait.inSeconds, inInclusiveRange(270, 330));
    }
  });

  test(
    'sends full facts, then the digest, then full facts when asked',
    () async {
      final transport = _FakeTransport([
        () => _challenge('a', last: 4, full: true),
        () => PostureReportResult(
          status: PostureReportStatus.compliant,
          digest: 'd' * 64,
          next: _challenge('b'),
        ),
        () => PostureReportResult(
          status: PostureReportStatus.compliant,
          digest: 'd' * 64,
          next: _challenge('c'),
        ),
        () => PostureReportResult(
          status: PostureReportStatus.fullReportRequired,
          next: _challenge('d', full: true),
        ),
        () => const PostureReportResult(
          status: PostureReportStatus.nonCompliant,
          failedChecks: ['disk encryption is required'],
          sessionEnded: true,
        ),
      ]);
      final monitor = _monitor(transport);
      await monitor.run();
      expect(monitor.status.value.state, PostureMonitorState.nonCompliant);
      expect(monitor.status.value.failedChecks, [
        'disk encryption is required',
      ]);
      final reports = transport.calls
          .where((c) => c['path'] == 'report')
          .toList();
      expect(reports.map((r) => r['nonce']), ['a', 'b', 'c', 'd']);
      expect(reports.map((r) => r['sequence']), [5, 6, 7, 8]);
      expect(reports[0]['facts'], isNotNull);
      expect(reports[1]['facts'], isNull);
      expect(reports[1]['digest'], 'd' * 64);
      expect(reports[2]['facts'], isNull);
      expect(reports[3]['facts'], isNotNull);
      expect(reports[0]['client_version'], '2.4.0');
    },
  );

  test('changed facts are sent in full', () async {
    late PostureMonitor monitor;
    final transport = _FakeTransport([
      () => _challenge('a'),
      () {
        _encrypted = false;
        return PostureReportResult(
          status: PostureReportStatus.compliant,
          digest: 'd' * 64,
          next: _challenge('b'),
        );
      },
      () => const PostureReportResult(
        status: PostureReportStatus.compliant,
        sessionEnded: true,
      ),
    ]);
    monitor = _monitor(transport);
    await monitor.run();
    final reports = transport.calls
        .where((c) => c['path'] == 'report')
        .toList();
    expect(reports, hasLength(2));
    expect((reports[1]['facts'] as Map)['disk_encrypted'], isFalse);
    expect(monitor.status.value.state, PostureMonitorState.stopped);
  });

  test('changed A2 probe fact (adbEnabled) triggers a full report', () async {
    var adbEnabled = false;
    final transport = _FakeTransport([
      () => _challenge('a'),
      () {
        adbEnabled = true;
        return PostureReportResult(
          status: PostureReportStatus.compliant,
          digest: 'd' * 64,
          next: _challenge('b'),
        );
      },
      () => const PostureReportResult(
        status: PostureReportStatus.compliant,
        sessionEnded: true,
      ),
    ]);
    final monitor = PostureMonitor(
      target: _target,
      transport: transport,
      collect: () async => DevicePostureFacts(
        os: PostureOs.android,
        clientVersion: '2.4.0',
        collectedAt: DateTime.now().millisecondsSinceEpoch ~/ 1000,
        diskEncrypted: true,
        factsRevision: 3,
        adbEnabled: adbEnabled,
      ),
      retryDelay: Duration.zero,
      random: Random(1),
    );
    await monitor.run();
    final reports = transport.calls
        .where((c) => c['path'] == 'report')
        .toList();
    expect(reports, hasLength(2));
    expect(reports[1]['facts'], isNotNull);
    expect((reports[1]['facts'] as Map)['adb_enabled'], isTrue);
  });

  test(
    're-challenges on an invalid nonce and retries when unreachable',
    () async {
      final transport = _FakeTransport([
        () => const PostureEdgeException(message: 'offline'),
        () => _challenge('a'),
        () => const PostureEdgeException(
          status: 428,
          code: 'posture_nonce_invalid',
          message: 'Posture report refused: expired nonce',
        ),
        () => _challenge('b', last: 9),
        () => const PostureEdgeException(status: 502, message: 'HTTP 502'),
        () => const PostureReportResult(
          status: PostureReportStatus.compliant,
          sessionEnded: true,
        ),
      ]);
      await _monitor(transport).run();
      final paths = transport.calls.map((c) => c['path']).toList();
      expect(paths, [
        'challenge',
        'challenge',
        'report',
        'challenge',
        'report',
        'report',
      ]);
      final reports = transport.calls
          .where((c) => c['path'] == 'report')
          .toList();
      expect(reports[1]['sequence'], 10);
      // The same nonce after a network error, with a larger sequence number.
      expect(reports[2]['nonce'], 'b');
      expect(reports[2]['sequence'], 11);
    },
  );

  test('a quarantined device keeps reporting until lifted', () async {
    final transport = _FakeTransport([
      () => _challenge('a'),
      () => PostureReportResult(
        status: PostureReportStatus.nonCompliant,
        failedChecks: const ['firewall is required'],
        sessionEnded: true,
        quarantined: true,
        next: _challenge('b'),
      ),
      () => const PostureReportResult(
        status: PostureReportStatus.compliant,
        sessionEnded: true,
      ),
    ]);
    final monitor = _monitor(transport);
    final states = <PostureMonitorState>[];
    monitor.status.addListener(() => states.add(monitor.status.value.state));
    await monitor.run();
    expect(states, contains(PostureMonitorState.quarantined));
    expect(monitor.status.value.state, PostureMonitorState.stopped);
    expect(monitor.status.value.message, contains('connect again'));
  });

  test('a refusal stops the loop, and cancel stops it too', () async {
    final refused = _FakeTransport([
      () => const PostureEdgeException(status: 401, message: 'unauthorized'),
    ]);
    final monitor = _monitor(refused);
    await monitor.run();
    expect(monitor.status.value.state, PostureMonitorState.stopped);
    expect(monitor.status.value.message, 'unauthorized');

    final waiting = PostureMonitor(
      target: _target,
      transport: _FakeTransport([
        () => const PostureChallenge(nonce: 'a', intervalSecs: 3600),
      ]),
      collect: _facts,
    );
    final running = waiting.run();
    await Future<void>.delayed(const Duration(milliseconds: 20));
    waiting.cancel();
    await running;
    expect(waiting.status.value.state, PostureMonitorState.stopped);
  });

  test('the transport speaks the Edge JSON API', () async {
    final adapter = _RecordingAdapter();
    final dio = Dio()..httpClientAdapter = adapter;
    final api = ProxyApi.forTesting(dio);
    final target = PostureMonitorTarget(
      proxyUrl: Uri.parse('https://edge.example.com/base'),
      locationId: 3,
      locationName: 'Office',
      pubkey: 'k',
      token: 't',
    );
    adapter.responseBody = {
      'nonce': 'n' * 64,
      'interval_secs': 300,
      'jitter_percent': 10,
      'full_report_period_secs': 900,
      'full_report_required': true,
      'expires_in_secs': 600,
      'last_sequence': 4,
    };
    final challenge = await api.postureChallenge(target);
    expect(challenge.nonce, 'n' * 64);
    expect(challenge.lastSequence, 4);
    expect(
      adapter.requests.last.uri.toString(),
      'https://edge.example.com/base/api/v1/posture/challenge',
    );
    expect(adapter.bodies.last, {
      'location_id': 3,
      'pubkey': 'k',
      'token': 't',
    });
    expect(adapter.requests.last.followRedirects, isFalse);

    adapter.responseBody = {
      'status': 2,
      'failed_checks': ['disk encryption is required'],
      'action': 2,
      'digest': 'd' * 64,
      'next': null,
      'session_ended': true,
      'quarantined': false,
    };
    final result = await api.postureReport(
      target,
      nonce: 'n' * 64,
      sequence: 5,
      clientVersion: '2.4.0',
      digest: 'd' * 64,
    );
    expect(result.status, PostureReportStatus.nonCompliant);
    expect(result.sessionEnded, isTrue);
    expect(result.next, isNull);
    expect(adapter.bodies.last['digest'], 'd' * 64);
    expect(adapter.bodies.last.containsKey('facts'), isFalse);
    expect(adapter.bodies.last['sequence'], 5);

    adapter.statusCode = 428;
    adapter.responseBody = {
      'error': 'Posture report refused: expired nonce',
      'code': 'posture_nonce_invalid',
    };
    await expectLater(
      api.postureReport(
        target,
        nonce: 'n' * 64,
        sequence: 6,
        clientVersion: '2.4.0',
        facts: await _facts(),
      ),
      throwsA(
        isA<PostureEdgeException>()
            .having((e) => e.nonceInvalid, 'nonceInvalid', isTrue)
            .having((e) => e.status, 'status', 428),
      ),
    );
    expect(adapter.bodies.last['facts'], isA<Map>());
    // Plain HTTP to a remote host is refused before anything is sent.
    final requests = adapter.requests.length;
    await expectLater(
      api.postureChallenge(
        PostureMonitorTarget(
          proxyUrl: Uri.parse('http://edge.example.com'),
          locationId: 3,
          locationName: 'Office',
          pubkey: 'k',
          token: 't',
        ),
      ),
      throwsFormatException,
    );
    expect(adapter.requests.length, requests);
  });

  test('PostureChallenge parses probes and forwards updated probes to collectWithProbes', () async {
    final adapter = _RecordingAdapter();
    final dio = Dio()..httpClientAdapter = adapter;
    final api = ProxyApi.forTesting(dio);
    final edgeTarget = PostureMonitorTarget(
      proxyUrl: Uri.parse('https://edge.example.com/base'),
      locationId: 3,
      locationName: 'Office',
      pubkey: 'device-public-key',
      token: 'polling-token',
    );
    adapter.responseBody = {
      'nonce': 'n' * 64,
      'interval_secs': 300,
      'jitter_percent': 10,
      'full_report_period_secs': 900,
      'full_report_required': false,
      'expires_in_secs': 600,
      'last_sequence': 0,
      'probes': {
        'custom_checks': [
          {
            'id': 'cc_bd',
            'kind': 7,
            'label': 'Bitdefender',
            'name': 'com.bitdefender.security',
            'min_version': '3.0',
          },
        ],
      },
    };
    final parsed = await api.postureChallenge(edgeTarget);
    expect(parsed.probes, isNotNull);
    expect(parsed.probes!.customChecks.single.id, 'cc_bd');
    expect(parsed.probes!.customChecks.single.kind, PostureCustomCheckKind.application);

    final seenProbes = <PostureProbeConfig?>[];
    final challenge = PostureChallenge(
      nonce: 'n' * 64,
      intervalSecs: 0,
      jitterPercent: 0,
      fullReportRequired: true,
      probes: parsed.probes,
    );
    final monitor = PostureMonitor(
      target: edgeTarget,
      transport: _FakeTransport([
        () => challenge,
        () => const PostureReportResult(
              status: PostureReportStatus.compliant,
              failedChecks: [],
              digest: 'dig-1',
              sessionEnded: true,
            ),
      ]),
      collect: _facts,
      collectWithProbes: (probes) async {
        seenProbes.add(probes);
        return _facts();
      },
      retryDelay: Duration.zero,
      random: Random(1),
    );
    await monitor.run();
    expect(seenProbes.single?.customChecks.single.id, 'cc_bd');
  });
}
