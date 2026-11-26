import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';
import 'package:mobile/data/client_identity.dart';
import 'package:mobile/data/posture/posture.dart';
import 'package:mobile/logging.dart';

/// Read-only platform probes. Android answers from the host activity
/// (`MainActivity.kt`: `KeyguardManager`, `DevicePolicyManager` and
/// `Settings.Global`), which need no permission. iOS answers the passcode
/// through `local_auth` (`LAContext`), which shows no prompt for this query,
/// and managed app configuration from `AppDelegate.swift`.
const _postureChannel = MethodChannel('local.xguard.mobile/posture');

/// Each probe is bounded so a stuck platform call cannot hold up a connect.
const _probeTimeout = Duration(seconds: 3);

Future<T?> _bounded<T>(Future<T?> Function() probe, String name) async {
  try {
    return await probe().timeout(_probeTimeout);
  } catch (e) {
    talker.warning('Posture probe $name failed: ${e.runtimeType}');
    return null;
  }
}

Future<Map<Object?, Object?>?> _androidFacts() =>
    _postureChannel.invokeMapMethod<Object?, Object?>('facts');

Future<bool?> _iosPasscodeSet() => LocalAuthentication().isDeviceSupported();

Future<Map<Object?, Object?>?> _iosFacts() =>
    _postureChannel.invokeMapMethod<Object?, Object?>('facts');

class InstalledAppInfo {
  final String version;
  final List<String> signerDigests;

  const InstalledAppInfo({
    required this.version,
    this.signerDigests = const [],
  });
}

Future<Map<String, InstalledAppInfo>?> _installedApps(
  List<String> packages,
) async {
  final raw = await _postureChannel.invokeMapMethod<Object?, Object?>(
    'installedApps',
    {'packages': packages},
  );
  if (raw == null) return null;
  final out = <String, InstalledAppInfo>{};
  for (final entry in raw.entries) {
    final pkg = entry.key;
    if (pkg is! String || pkg.isEmpty) continue;
    final val = entry.value;
    if (val is String) {
      out[pkg] = InstalledAppInfo(version: val);
    } else if (val is Map) {
      final version = val['version'] is String ? val['version'] as String : '';
      final rawSigners = val['signers'];
      final signers = rawSigners is List
          ? rawSigners.whereType<String>().toList(growable: false)
          : const <String>[];
      out[pkg] = InstalledAppInfo(version: version, signerDigests: signers);
    }
  }
  return out;
}

String _normalizeCertDigest(String raw) {
  var s = raw.trim();
  if (s.toLowerCase().startsWith('sha256:')) {
    s = s.substring(7);
  }
  return s.replaceAll(RegExp(r'[:\s]'), '').toLowerCase();
}

/// Evaluates custom posture checks on mobile. Only Android `APPLICATION` checks
/// (declared in `AndroidManifest.xml` `<queries>`) are supported; iOS and all
/// other condition kinds return [PostureCheckOutcome.unknown].
List<PostureCustomCheckResult> evaluateMobileCustomChecks({
  required PostureOs os,
  required List<PostureCustomCheck> checks,
  Map<String, InstalledAppInfo>? installedApps,
}) {
  if (checks.isEmpty) return const [];
  return checks.map((check) {
    final expectedId = canonicalProbeId(check);
    if (expectedId == null || check.id != expectedId) {
      return PostureCustomCheckResult(
        id: check.id,
        outcome: PostureCheckOutcome.unknown,
      );
    }
    if (os != PostureOs.android ||
        check.kind != PostureCustomCheckKind.application ||
        installedApps == null) {
      return PostureCustomCheckResult(
        id: check.id,
        outcome: PostureCheckOutcome.unknown,
      );
    }
    final pkg = (check.name ?? '').trim();
    if (pkg.isEmpty) {
      return PostureCustomCheckResult(
        id: check.id,
        outcome: PostureCheckOutcome.unknown,
      );
    }
    final app = installedApps[pkg];
    if (app == null) {
      return PostureCustomCheckResult(
        id: check.id,
        outcome: PostureCheckOutcome.falseOutcome,
      );
    }
    final requiredSigner = check.signer?.trim();
    if (requiredSigner != null && requiredSigner.isNotEmpty) {
      final expectedHex = _normalizeCertDigest(requiredSigner);
      if (expectedHex.isEmpty || app.signerDigests.isEmpty) {
        return PostureCustomCheckResult(
          id: check.id,
          outcome: PostureCheckOutcome.unknown,
        );
      }
      final matched = app.signerDigests.any(
        (d) => _normalizeCertDigest(d) == expectedHex,
      );
      if (!matched) {
        return PostureCustomCheckResult(
          id: check.id,
          outcome: PostureCheckOutcome.falseOutcome,
        );
      }
    }
    final minVer = check.minVersion?.trim();
    if (minVer != null && minVer.isNotEmpty) {
      final ok = dottedVersionAtLeast(app.version, minVer);
      if (ok == null) {
        return PostureCustomCheckResult(
          id: check.id,
          outcome: PostureCheckOutcome.unknown,
        );
      }
      return PostureCustomCheckResult(
        id: check.id,
        outcome: ok
            ? PostureCheckOutcome.trueOutcome
            : PostureCheckOutcome.falseOutcome,
      );
    }
    return PostureCustomCheckResult(
      id: check.id,
      outcome: PostureCheckOutcome.trueOutcome,
    );
  }).toList();
}

bool? _bool(Map<Object?, Object?>? map, String key) {
  final value = map?[key];
  return value is bool ? value : null;
}

/// Collects the device's posture facts. Never throws: a fact that cannot be
/// read is left out.
Future<DevicePostureFacts> collectPostureFacts({
  ClientIdentitySource? identity,
  DateTime Function() now = DateTime.now,
  PostureProbeConfig? probes,
}) async {
  final source = identity ?? clientIdentity;
  final resolved = await _bounded(source.get, 'identity');
  final facts = resolved?.facts;
  final os = switch (facts?.kind) {
    PlatformKind.android => PostureOs.android,
    PlatformKind.ios => PostureOs.ios,
    _ =>
      Platform.isAndroid
          ? PostureOs.android
          : Platform.isIOS
          ? PostureOs.ios
          : PostureOs.unspecified,
  };

  bool? deviceSecure;
  int? encryptionStatus;
  bool? managed;
  bool? developerOptions;
  bool? adb;
  Map<String, InstalledAppInfo>? installedApps;
  final requestedPackages = (probes?.customChecks ?? const [])
      .where((c) => c.kind == PostureCustomCheckKind.application)
      .map((c) => (c.name ?? '').trim())
      .where((pkg) => pkg.isNotEmpty)
      .toSet()
      .toList();
  if (os == PostureOs.android) {
    final android = await _bounded(_androidFacts, 'android');
    final status = android?['encryptionStatus'];
    deviceSecure = _bool(android, 'deviceSecure');
    encryptionStatus = status is int ? status : null;
    managed = _bool(android, 'managed');
    developerOptions = _bool(android, 'developerOptions');
    adb = _bool(android, 'adb');
    if (requestedPackages.isNotEmpty) {
      installedApps = await _bounded(
        () => _installedApps(requestedPackages),
        'installedApps',
      );
    }
  } else if (os == PostureOs.ios) {
    deviceSecure = await _bounded(_iosPasscodeSet, 'passcode');
    managed = _bool(await _bounded(_iosFacts, 'ios'), 'managedAppConfig');
  }

  final customResults = evaluateMobileCustomChecks(
    os: os,
    checks: probes?.customChecks ?? const [],
    installedApps: installedApps,
  );
  final catalogDigest =
      (probes != null && probes.catalogProducts.isNotEmpty)
      ? computeCatalogDigest(probes.catalogProducts)
      : null;

  return buildPostureFacts(
    PostureProbes(
      os: os,
      osVersion: facts?.osVersion,
      clientVersion: resolved?.version,
      deviceSecure: deviceSecure,
      androidEncryptionStatus: encryptionStatus,
      androidSecurityPatch: facts?.androidSecurityPatch,
      managed: managed,
      developerOptions: developerOptions,
      adb: adb,
      customCheckResults: customResults,
      catalogDigest: catalogDigest,
    ),
    now(),
  );
}
