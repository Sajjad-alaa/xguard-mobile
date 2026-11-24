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

bool? _bool(Map<Object?, Object?>? map, String key) {
  final value = map?[key];
  return value is bool ? value : null;
}

/// Collects the device's posture facts. Never throws: a fact that cannot be
/// read is left out.
Future<DevicePostureFacts> collectPostureFacts({
  ClientIdentitySource? identity,
  DateTime Function() now = DateTime.now,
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
  if (os == PostureOs.android) {
    final android = await _bounded(_androidFacts, 'android');
    final status = android?['encryptionStatus'];
    deviceSecure = _bool(android, 'deviceSecure');
    encryptionStatus = status is int ? status : null;
    managed = _bool(android, 'managed');
    developerOptions = _bool(android, 'developerOptions');
    adb = _bool(android, 'adb');
  } else if (os == PostureOs.ios) {
    deviceSecure = await _bounded(_iosPasscodeSet, 'passcode');
    managed = _bool(await _bounded(_iosFacts, 'ios'), 'managedAppConfig');
  }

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
    ),
    now(),
  );
}
