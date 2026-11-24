// XGuard continuous device posture: the scan loop that runs while the VPN is
// connected to a location with posture policies. Mirrors `PostureChallenge*`,
// `PostureReport*` in `proto/common/client_types.proto` (xguard-proto
// feat/posture-continuous).
//
// The app asks Edge for a challenge (`POST /api/v1/posture/challenge`), then
// every interval (with jitter) collects the facts and answers the nonce with a
// larger sequence number (`POST /api/v1/posture/report`). Unchanged facts are
// sent as the digest Core returned for them; full facts go out when they
// changed, when Core asks, and at least every full-report period.
//
// Platform limits: the loop runs in the app's Dart isolate. iOS suspends an app
// shortly after it leaves the foreground (the packet tunnel extension keeps
// the VPN up but cannot run this Dart code), so reports stop and Core treats
// the device as having stopped reporting after the policy's grace period.
// Android keeps the isolate while the process lives, but may kill a
// background app; the VPN service keeps the tunnel up either way.

import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:mobile/data/posture/hwkey.dart';
import 'package:mobile/data/posture/posture.dart';

/// `PostureReportStatus` on the wire.
enum PostureReportStatus {
  unspecified,
  compliant,
  nonCompliant,
  fullReportRequired;

  static PostureReportStatus fromWire(Object? value) => switch (value) {
    1 => compliant,
    2 => nonCompliant,
    3 => fullReportRequired,
    _ => unspecified,
  };
}

int _int(Object? value, [int fallback = 0]) =>
    value is int ? value : (value is num ? value.toInt() : fallback);

String _string(Object? value) => value is String ? value : '';

bool _bool(Object? value) => value == true;

/// A scan schedule and single-use nonce from Core.
class PostureChallenge {
  final String nonce;
  final int intervalSecs;
  final int jitterPercent;
  final int fullReportPeriodSecs;
  final bool fullReportRequired;
  final int expiresInSecs;
  final int lastSequence;
  final PostureProbeConfig? probes;

  const PostureChallenge({
    required this.nonce,
    required this.intervalSecs,
    this.jitterPercent = 10,
    this.fullReportPeriodSecs = 900,
    this.fullReportRequired = false,
    this.expiresInSecs = 0,
    this.lastSequence = 0,
    this.probes,
  });

  static PostureChallenge? fromJson(Object? json) {
    if (json is! Map) return null;
    final nonce = _string(json['nonce']);
    if (nonce.isEmpty) return null;
    return PostureChallenge(
      nonce: nonce,
      intervalSecs: _int(json['interval_secs'], 300),
      jitterPercent: _int(json['jitter_percent'], 10),
      fullReportPeriodSecs: _int(json['full_report_period_secs'], 900),
      fullReportRequired: _bool(json['full_report_required']),
      expiresInSecs: _int(json['expires_in_secs']),
      lastSequence: _int(json['last_sequence']),
      probes: PostureProbeConfig.fromJson(json['probes']),
    );
  }
}

/// Core's answer to a report.
class PostureReportResult {
  final PostureReportStatus status;
  final List<String> failedChecks;
  final String digest;
  final PostureChallenge? next;
  final bool sessionEnded;
  final bool quarantined;

  const PostureReportResult({
    required this.status,
    this.failedChecks = const [],
    this.digest = '',
    this.next,
    this.sessionEnded = false,
    this.quarantined = false,
  });

  static PostureReportResult fromJson(Object? json) {
    if (json is! Map) {
      throw const FormatException('Invalid posture report response');
    }
    final checks = json['failed_checks'];
    return PostureReportResult(
      status: PostureReportStatus.fromWire(json['status']),
      failedChecks: checks is List
          ? checks.whereType<String>().take(16).toList()
          : const [],
      digest: _string(json['digest']),
      next: PostureChallenge.fromJson(json['next']),
      sessionEnded: _bool(json['session_ended']),
      quarantined: _bool(json['quarantined']),
    );
  }
}

/// A failed request to Edge. [status] is null when Edge was not reached.
class PostureEdgeException implements Exception {
  final int? status;
  final String? code;
  final String message;

  const PostureEdgeException({this.status, this.code, required this.message});

  bool get unreachable => status == null || status! >= 500;
  bool get nonceInvalid => code == 'posture_nonce_invalid';
  bool get rateLimited => code == 'posture_rate_limited' || status == 429;

  @override
  String toString() => 'PostureEdgeException($status, $code): $message';
}

/// Where and as whom to report.
class PostureMonitorTarget {
  final String? instanceId;
  final Uri proxyUrl;
  final int locationId;
  final String locationName;
  final String pubkey;
  final String token;

  const PostureMonitorTarget({
    this.instanceId,
    required this.proxyUrl,
    required this.locationId,
    required this.locationName,
    required this.pubkey,
    required this.token,
  });
}

/// The two Edge calls (implemented by `ProxyApi`, faked in tests).
abstract interface class PostureReportTransport {
  Future<PostureChallenge> postureChallenge(PostureMonitorTarget target);

  Future<PostureReportResult> postureReport(
    PostureMonitorTarget target, {
    required String nonce,
    required int sequence,
    required String clientVersion,
    DevicePostureFacts? facts,
    String digest,
    String? hardwareKeySignature,
    String? hardwareKeyFingerprint,
  });
}

/// A local digest of the facts, for change detection only: SHA-256 of the JSON
/// with sorted keys and without `collected_at`. What is sent in digest-only
/// reports is the digest Core returned, so this need not match Core's.
String localFactsDigest(DevicePostureFacts facts) {
  final json = Map<String, dynamic>.from(facts.toJson())
    ..remove('collected_at');
  final keys = json.keys.toList()..sort();
  final canonical = jsonEncode({for (final key in keys) key: json[key]});
  return sha256.convert(utf8.encode(canonical)).toString();
}

/// A wait of [interval] ± [jitterPercent].
Duration jittered(Duration interval, int jitterPercent, Random random) {
  final spread = interval.inMilliseconds * jitterPercent.clamp(0, 50) / 100.0;
  final offset = spread * (random.nextDouble() * 2 - 1);
  return Duration(
    milliseconds: max(0, (interval.inMilliseconds + offset).round()),
  );
}

enum PostureMonitorState {
  starting,
  compliant,
  nonCompliant,
  quarantined,
  unreachable,
  stopped,
}

@immutable
class PostureMonitorStatus {
  final PostureMonitorState state;
  final List<String> failedChecks;
  final DateTime? lastReportAt;
  final String message;

  const PostureMonitorStatus({
    required this.state,
    this.failedChecks = const [],
    this.lastReportAt,
    this.message = '',
  });
}

/// Refused challenges in a row (no session yet, for example) before stopping.
const _maxChallengeRefusals = 3;
const _minInterval = Duration(seconds: 1);
const _maxInterval = Duration(hours: 1);

/// One scan loop. [run] returns when the session ended, Core refused the
/// device, or [cancel] was called.
class PostureMonitor {
  final PostureMonitorTarget target;
  final PostureReportTransport transport;
  final Future<DevicePostureFacts> Function() collect;
  final Future<DevicePostureFacts> Function(PostureProbeConfig? probes)?
  collectWithProbes;

  /// Sent with every report; empty uses the version in the collected facts.
  final String clientVersion;
  final Duration retryDelay;
  final HardwareKeyClient? hwKey;
  final Random _random;
  final _cancelled = Completer<void>();
  final ValueNotifier<PostureMonitorStatus> status = ValueNotifier(
    const PostureMonitorStatus(state: PostureMonitorState.starting),
  );

  PostureMonitor({
    required this.target,
    required this.transport,
    required this.collect,
    this.collectWithProbes,
    this.clientVersion = '',
    this.retryDelay = const Duration(seconds: 30),
    this.hwKey,
    Random? random,
  }) : _random = random ?? Random();

  bool get isCancelled => _cancelled.isCompleted;

  void cancel() {
    if (!_cancelled.isCompleted) _cancelled.complete();
  }

  /// Waits [duration]; false when cancelled meanwhile.
  Future<bool> _sleep(Duration duration) async {
    if (isCancelled) return false;
    if (duration <= Duration.zero) return true;
    final timer = Completer<void>();
    final handle = Timer(duration, timer.complete);
    await Future.any([timer.future, _cancelled.future]);
    handle.cancel();
    return !isCancelled;
  }

  void _set(PostureMonitorStatus next) => status.value = next;

  void _stop(String message, {PostureMonitorState? state}) {
    _set(
      PostureMonitorStatus(
        state: state ?? PostureMonitorState.stopped,
        failedChecks: status.value.failedChecks,
        lastReportAt: status.value.lastReportAt,
        message: message,
      ),
    );
  }

  Future<void> run() async {
    var sequence = 0;
    PostureChallenge? challenge;
    String? serverDigest;
    String? lastLocal;
    DateTime? lastFull;
    var sendNow = false;
    var retry = false;
    var refusals = 0;
    PostureProbeConfig? currentProbes;
    while (true) {
      if (isCancelled) return _stop('stopped');
      var current = challenge;
      challenge = null;
      if (current == null) {
        try {
          current = await transport.postureChallenge(target);
          refusals = 0;
          sequence = max(sequence, current.lastSequence);
          if (current.probes case final p?) currentProbes = p;
        } on PostureEdgeException catch (e) {
          if (e.unreachable) {
            _set(
              PostureMonitorStatus(
                state: PostureMonitorState.unreachable,
                lastReportAt: status.value.lastReportAt,
                message: e.message,
              ),
            );
            if (!await _sleep(retryDelay)) return _stop('stopped');
            continue;
          }
          refusals++;
          final retryable = e.rateLimited || e.status == 428;
          if (retryable && refusals < _maxChallengeRefusals) {
            if (!await _sleep(retryDelay)) return _stop('stopped');
            continue;
          }
          return _stop(e.message);
        }
      }
      final interval = Duration(seconds: current.intervalSecs);
      final bounded = interval < _minInterval
          ? _minInterval
          : (interval > _maxInterval ? _maxInterval : interval);
      final wait = sendNow
          ? Duration.zero
          : (retry
                ? retryDelay
                : jittered(bounded, current.jitterPercent, _random));
      if (!await _sleep(wait)) return _stop('stopped');

      if (current.probes case final p?) currentProbes = p;
      final facts = await (collectWithProbes != null
          ? collectWithProbes!(currentProbes)
          : collect());
      final local = localFactsDigest(facts);
      final fullPeriod = Duration(seconds: current.fullReportPeriodSecs);
      final full =
          sendNow ||
          current.fullReportRequired ||
          serverDigest == null ||
          lastLocal != local ||
          lastFull == null ||
          DateTime.now().difference(lastFull) >= fullPeriod;
      sequence++;
      sendNow = false;
      retry = false;
      String? hwSig;
      String? hwFp;
      final instanceId = target.instanceId;
      if (hwKey != null && instanceId != null && instanceId.isNotEmpty) {
        final effectiveDigest = full
            ? canonicalFactsDigest(facts)
            : serverDigest;
        final msg = hwReportMessage(
          target.locationId,
          target.pubkey,
          current.nonce,
          sequence,
          effectiveDigest,
        );
        try {
          final signed = await hwKey!.signPayload(instanceId, msg);
          hwSig = signed.signature;
          hwFp = signed.fingerprint;
        } catch (_) {}
      }
      final PostureReportResult result;
      try {
        result = await transport.postureReport(
          target,
          nonce: current.nonce,
          sequence: sequence,
          clientVersion: clientVersion.isNotEmpty
              ? clientVersion
              : facts.clientVersion,
          facts: full ? facts : null,
          digest: full ? '' : serverDigest,
          hardwareKeySignature: hwSig,
          hardwareKeyFingerprint: hwFp,
        );
      } on PostureEdgeException catch (e) {
        if (e.unreachable) {
          _set(
            PostureMonitorStatus(
              state: PostureMonitorState.unreachable,
              lastReportAt: status.value.lastReportAt,
              message: e.message,
            ),
          );
          // The nonce may still be valid; Core refuses it if it was used.
          challenge = current;
          retry = true;
        } else if (e.nonceInvalid) {
          // Ask for a new challenge.
        } else if (e.rateLimited) {
          if (!await _sleep(retryDelay)) return _stop('stopped');
        } else {
          return _stop(e.message);
        }
        continue;
      }

      if (result.status == PostureReportStatus.fullReportRequired) {
        serverDigest = null;
        sendNow = true;
      } else {
        if (full) {
          lastFull = DateTime.now();
          lastLocal = local;
          serverDigest = result.digest.isEmpty ? null : result.digest;
        }
        final compliant = result.status == PostureReportStatus.compliant;
        _set(
          PostureMonitorStatus(
            state: result.quarantined
                ? PostureMonitorState.quarantined
                : (compliant
                      ? PostureMonitorState.compliant
                      : PostureMonitorState.nonCompliant),
            failedChecks: result.failedChecks,
            lastReportAt: DateTime.now(),
          ),
        );
        if (result.sessionEnded && !result.quarantined) {
          return _stop(
            compliant
                ? 'the device complies; connect again'
                : 'disconnected: the device no longer meets the posture policies',
            state: compliant
                ? PostureMonitorState.stopped
                : PostureMonitorState.nonCompliant,
          );
        }
      }
      challenge = result.next;
      if (challenge == null) return _stop('Core ended the posture monitoring');
    }
  }
}

/// The app's single monitor (the app has one tunnel at a time).
class PostureMonitors {
  PostureMonitor? _current;

  PostureMonitor? get current => _current;

  /// Starts monitoring, replacing any earlier monitor.
  PostureMonitor start(PostureMonitor monitor) {
    stop();
    _current = monitor;
    unawaited(
      monitor.run().whenComplete(() {
        if (identical(_current, monitor) && monitor.isCancelled) {
          _current = null;
        }
      }),
    );
    return monitor;
  }

  void stop() {
    _current?.cancel();
    _current = null;
  }
}

final postureMonitors = PostureMonitors();
