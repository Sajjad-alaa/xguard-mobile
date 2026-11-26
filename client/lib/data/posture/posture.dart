// XGuard device posture: the facts the app reports about its own device when it
// connects to a location with posture policies. Mirrors `DevicePostureFacts`
// and `PostureOs` in `proto/common/client_types.proto` (xguard-proto 60b7160).
//
// The facts are an attestation, not proof: Core cannot verify them. Missing
// facts are left out of the JSON and Core treats them as unknown, which fails
// every rule that needs them.

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// `PostureOs` on the wire.
enum PostureOs {
  unspecified(0),
  linux(1),
  macos(2),
  windows(3),
  ios(4),
  android(5);

  final int wire;

  const PostureOs(this.wire);
}

/// Core accepts dotted numbers of at most 4 parts of up to 5 digits.
final _dottedVersion = RegExp(r'^\d{1,5}(\.\d{1,5}){0,3}$');
final _patchDate = RegExp(r'^(\d{4})-(\d{2})-(\d{2})$');

/// Longest string fact sent; Core caps them as well.
const int _maxStringFact = 128;

/// `DevicePostureFacts.facts_revision`: the set of facts this app knows how to
/// report. Revision 2 is "every fact the platform can detect": on a phone that
/// is OS version, screen lock, storage encryption and (Android) patch level.
/// Revision 3 adds the enterprise probes a phone can report: management (MDM
/// work profile or device owner on Android, managed app configuration on iOS)
/// and, on Android, developer options and USB debugging. Core uses it to tell
/// an app that is too old to report a fact from one that could not determine
/// it.
/// Revision 4 adds custom check evaluation results (`custom_check_results`),
/// catalog AV/EDR entries, and Windows AV fields on the wire.
const int postureFactsRevision = 4;

enum PostureCheckOutcome {
  unspecified(0),
  trueOutcome(1),
  falseOutcome(2),
  unknown(3);

  final int wire;

  const PostureCheckOutcome(this.wire);
}

enum PostureCustomCheckKind {
  unspecified(0),
  process(1),
  fileExists(2),
  fileHash(3),
  fileVersion(4),
  registry(5),
  service(6),
  application(7),
  configProfile(8);

  final int wire;

  const PostureCustomCheckKind(this.wire);

  static PostureCustomCheckKind fromWire(Object? value) => switch (value) {
    1 => process,
    2 => fileExists,
    3 => fileHash,
    4 => fileVersion,
    5 => registry,
    6 => service,
    7 => application,
    8 => configProfile,
    _ => unspecified,
  };
}

String? _parseRegistryOp(Object? value) => switch (value) {
  1 || 'exists' || 'EXISTS' || 'POSTURE_REGISTRY_OPERATOR_EXISTS' => 'exists',
  2 || 'equals' || 'EQUALS' || 'POSTURE_REGISTRY_OPERATOR_EQUALS' => 'equals',
  3 || 'contains' || 'CONTAINS' || 'POSTURE_REGISTRY_OPERATOR_CONTAINS' =>
    'contains',
  4 || 'at_least' || 'AT_LEAST' || 'POSTURE_REGISTRY_OPERATOR_AT_LEAST' =>
    'at_least',
  _ => null,
};

String? _parseServiceState(Object? value) => switch (value) {
  1 || 'installed' || 'INSTALLED' || 'POSTURE_SERVICE_STATE_INSTALLED' =>
    'installed',
  2 || 'running' || 'RUNNING' || 'POSTURE_SERVICE_STATE_RUNNING' => 'running',
  _ => null,
};

int _compareUtf8(String a, String b) {
  final ba = utf8.encode(a);
  final bb = utf8.encode(b);
  final len = ba.length < bb.length ? ba.length : bb.length;
  for (var i = 0; i < len; i++) {
    if (ba[i] != bb[i]) return ba[i] - bb[i];
  }
  return ba.length - bb.length;
}

class PostureCustomCheck {
  final String id;
  final PostureCustomCheckKind kind;
  final String? label;
  final String? name;
  final String? path;
  final String? signer;
  final String? sha256;
  final String? minVersion;
  final String? registryValueName;
  final String? registryOp;
  final String? registryExpected;
  final String? serviceState;
  final String? profileId;

  const PostureCustomCheck({
    required this.id,
    required this.kind,
    this.label,
    this.name,
    this.path,
    this.signer,
    this.sha256,
    this.minVersion,
    this.registryValueName,
    this.registryOp,
    this.registryExpected,
    this.serviceState,
    this.profileId,
  });

  static PostureCustomCheck? fromJson(Object? json) {
    if (json is! Map) return null;
    final id = json['id'];
    if (id is! String || id.isEmpty) return null;
    return PostureCustomCheck(
      id: id,
      kind: PostureCustomCheckKind.fromWire(json['kind']),
      label: json['label'] is String ? json['label'] as String : null,
      name: json['name'] is String ? json['name'] as String : null,
      path: json['path'] is String ? json['path'] as String : null,
      signer: json['signer'] is String ? json['signer'] as String : null,
      sha256: json['sha256'] is String ? json['sha256'] as String : null,
      minVersion: json['min_version'] is String
          ? json['min_version'] as String
          : null,
      registryValueName: json['registry_value_name'] is String
          ? json['registry_value_name'] as String
          : null,
      registryOp: _parseRegistryOp(json['registry_op']),
      registryExpected: json['registry_expected'] is String
          ? json['registry_expected'] as String
          : null,
      serviceState: _parseServiceState(json['service_state']),
      profileId: json['profile_id'] is String
          ? json['profile_id'] as String
          : null,
    );
  }
}

/// Computes the canonical `cc_<16 hex>` identifier matching Core's
/// `CustomCheckCondition::canonical_probe_id()` byte-for-byte, or `null` when
/// [check.kind] is unspecified.
String? canonicalProbeId(PostureCustomCheck check) {
  final kindStr = switch (check.kind) {
    PostureCustomCheckKind.process => 'process',
    PostureCustomCheckKind.fileExists => 'file_exists',
    PostureCustomCheckKind.fileHash => 'file_hash',
    PostureCustomCheckKind.fileVersion => 'file_version',
    PostureCustomCheckKind.registry => 'registry',
    PostureCustomCheckKind.service => 'service',
    PostureCustomCheckKind.application => 'application',
    PostureCustomCheckKind.configProfile => 'config_profile',
    PostureCustomCheckKind.unspecified => null,
  };
  if (kindStr == null) return null;

  final out = BytesBuilder(copy: false);
  out.add(utf8.encode(kindStr));
  for (final field in [
    check.name,
    check.path,
    check.signer,
    check.sha256,
    check.minVersion,
    check.registryValueName,
    check.registryOp,
    check.registryExpected,
    check.serviceState,
    check.profileId,
  ]) {
    out.addByte(0x1f);
    if (field != null) {
      out.add(utf8.encode(field));
    }
  }
  final hexDigest = sha256.convert(out.toBytes()).toString();
  return 'cc_${hexDigest.substring(0, 16)}';
}

class PostureCatalogProduct {
  final String id;
  final String name;
  final List<String> processNames;
  final List<String> serviceNames;
  final List<String> installPaths;
  final List<String> bundleIds;
  final List<String> packageNames;
  final List<String> linuxPackages;
  final String? windowsSigner;
  final String? macosTeamId;

  const PostureCatalogProduct({
    required this.id,
    this.name = '',
    this.processNames = const [],
    this.serviceNames = const [],
    this.installPaths = const [],
    this.bundleIds = const [],
    this.packageNames = const [],
    this.linuxPackages = const [],
    this.windowsSigner,
    this.macosTeamId,
  });

  static List<String> _stringList(Object? raw) => raw is List
      ? raw.whereType<String>().toList(growable: false)
      : const <String>[];

  static PostureCatalogProduct? fromJson(Object? json) {
    if (json is! Map) return null;
    final id = json['id'];
    if (id is! String || id.isEmpty) return null;
    return PostureCatalogProduct(
      id: id,
      name: json['name'] is String ? json['name'] as String : '',
      processNames: _stringList(json['process_names']),
      serviceNames: _stringList(json['service_names']),
      installPaths: _stringList(json['install_paths']),
      bundleIds: _stringList(json['bundle_ids']),
      packageNames: _stringList(json['package_names']),
      linuxPackages: _stringList(json['linux_packages']),
      windowsSigner: json['windows_signer'] is String
          ? json['windows_signer'] as String
          : null,
      macosTeamId: json['macos_team_id'] is String
          ? json['macos_team_id'] as String
          : null,
    );
  }
}

/// Computes the canonical lowercase 64-char hex SHA-256 digest of
/// [products] matching Core's `catalog::catalog_digest()` byte-for-byte.
String computeCatalogDigest(List<PostureCatalogProduct> products) {
  final sorted = products.toList()..sort((a, b) => _compareUtf8(a.id, b.id));
  final deduped = <PostureCatalogProduct>[];
  for (final p in sorted) {
    if (deduped.isEmpty || deduped.last.id != p.id) {
      deduped.add(p);
    }
  }

  final out = BytesBuilder(copy: false);
  for (var idx = 0; idx < deduped.length; idx++) {
    if (idx > 0) out.addByte(0x1e);
    final product = deduped[idx];
    out.add(utf8.encode(product.id));
    for (final list in [
      product.processNames,
      product.serviceNames,
      product.installPaths,
      product.bundleIds,
      product.packageNames,
      product.linuxPackages,
    ]) {
      final items = list.toList()..sort(_compareUtf8);
      final unique = <String>[];
      for (final item in items) {
        if (unique.isEmpty || unique.last != item) {
          unique.add(item);
        }
      }
      out.addByte(0x1f);
      for (var j = 0; j < unique.length; j++) {
        if (j > 0) out.addByte(0x1d);
        out.add(utf8.encode(unique[j]));
      }
    }
    for (final opt in [product.windowsSigner, product.macosTeamId]) {
      out.addByte(0x1f);
      if (opt != null) {
        out.add(utf8.encode(opt));
      }
    }
  }
  return sha256.convert(out.toBytes()).toString();
}

class PostureProbeConfig {
  final List<PostureCustomCheck> customChecks;
  final List<PostureCatalogProduct> catalogProducts;

  const PostureProbeConfig({
    this.customChecks = const [],
    this.catalogProducts = const [],
  });

  static PostureProbeConfig? fromJson(Object? json) {
    if (json is! Map) return null;
    final rawChecks = json['custom_checks'];
    final checks = rawChecks is List
        ? rawChecks
              .map(PostureCustomCheck.fromJson)
              .whereType<PostureCustomCheck>()
              .toList()
        : const <PostureCustomCheck>[];
    final rawCatalog = json['catalog_products'];
    final catalogProducts = rawCatalog is List
        ? rawCatalog
              .map(PostureCatalogProduct.fromJson)
              .whereType<PostureCatalogProduct>()
              .toList()
        : const <PostureCatalogProduct>[];
    return PostureProbeConfig(
      customChecks: checks,
      catalogProducts: catalogProducts,
    );
  }
}

class PostureCustomCheckResult {
  final String id;
  final PostureCheckOutcome outcome;
  final String? matchedDetail;

  const PostureCustomCheckResult({
    required this.id,
    required this.outcome,
    this.matchedDetail,
  });

  Map<String, dynamic> toJson() => {
    'id': id,
    'outcome': outcome.wire,
    'matched_detail': ?matchedDetail,
  };
}

class PostureEdrAgent {
  final String id;
  final bool running;
  final bool? vendorSigned;
  final String? signer;

  const PostureEdrAgent({
    required this.id,
    required this.running,
    this.vendorSigned,
    this.signer,
  });

  Map<String, dynamic> toJson() => {
    'id': id,
    'running': running,
    'vendor_signed': ?vendorSigned,
    'signer': ?signer,
  };
}

class PostureWindowsAvStatus {
  final String productName;
  final int? productState;
  final bool enabled;
  final bool definitionsUpToDate;
  final bool? realtimeProtectionEnabled;
  final int? signatureAgeDays;

  const PostureWindowsAvStatus({
    required this.productName,
    this.productState,
    required this.enabled,
    required this.definitionsUpToDate,
    this.realtimeProtectionEnabled,
    this.signatureAgeDays,
  });

  Map<String, dynamic> toJson() => {
    'product_name': productName,
    'product_state': ?productState,
    'enabled': enabled,
    'definitions_up_to_date': definitionsUpToDate,
    'realtime_protection_enabled': ?realtimeProtectionEnabled,
    'signature_age_days': ?signatureAgeDays,
  };
}

/// Compares dotted numeric versions (`"2.4.1"` >= `"2.4"`).
bool? dottedVersionAtLeast(String actual, String minimum) {
  List<int>? parse(String raw) {
    final cleaned = raw.trim().split(RegExp(r'[-+ ~:]')).first.trim();
    if (cleaned.isEmpty) return null;
    final parts = <int>[];
    for (final seg in cleaned.split('.')) {
      final n = int.tryParse(seg);
      if (n == null || n < 0) return null;
      parts.add(n);
    }
    return parts.isEmpty || parts.length > 8 ? null : parts;
  }

  final a = parse(actual);
  final b = parse(minimum);
  if (a == null || b == null) return null;
  final len = a.length > b.length ? a.length : b.length;
  for (var i = 0; i < len; i++) {
    final av = i < a.length ? a[i] : 0;
    final bv = i < b.length ? b[i] : 0;
    if (av != bv) return av > bv;
  }
  return true;
}

/// The leading dotted number of a version string ("17.5.1", "14",
/// "15.0.0 (beta)" → "15.0.0"), or null when there is none.
String? normalizeOsVersion(String? raw) {
  if (raw == null) return null;
  final match = RegExp(r'^\s*(\d+(?:\.\d+)*)').firstMatch(raw);
  if (match == null) return null;
  final parts = match.group(1)!.split('.');
  final version = parts.take(4).join('.');
  return _dottedVersion.hasMatch(version) ? version : null;
}

/// A valid `YYYY-MM-DD` Android security patch level, or null.
String? normalizePatchDate(String? raw) {
  if (raw == null) return null;
  final value = raw.trim();
  final match = _patchDate.firstMatch(value);
  if (match == null) return null;
  final year = int.parse(match.group(1)!);
  final month = int.parse(match.group(2)!);
  final day = int.parse(match.group(3)!);
  final date = DateTime.utc(year, month, day);
  if (year < 2000 ||
      date.year != year ||
      date.month != month ||
      date.day != day) {
    return null;
  }
  return value;
}

String? _cleanString(String? value) {
  if (value == null) return null;
  final cleaned = value.replaceAll(RegExp(r'[\x00-\x1F\x7F]'), '').trim();
  if (cleaned.isEmpty) return null;
  return cleaned.length > _maxStringFact
      ? cleaned.substring(0, _maxStringFact)
      : cleaned;
}

class DevicePostureFacts {
  final PostureOs os;
  final String? osVersion;
  final String? osName;
  final String clientVersion;
  final bool? diskEncrypted;
  final bool? screenLockEnabled;
  final bool? deviceIntegrity;
  final String? securityPatchDate;

  /// Managed by an MDM: Android work profile or device owner, iOS managed app
  /// configuration present.
  final bool? mdmEnrolled;

  /// Android developer options are on.
  final bool? developerOptionsEnabled;

  /// Android USB debugging (ADB) is on.
  final bool? adbEnabled;

  /// Evaluated custom check outcomes (facts revision 4).
  final List<PostureCustomCheckResult> customCheckResults;
  final List<PostureEdrAgent> edrAgents;
  final List<PostureWindowsAvStatus> windowsAvProducts;
  final String? catalogVersion;
  final int? avSignatureAgeDays;
  final String? catalogDigest;

  /// Unix seconds, client clock.
  final int collectedAt;

  /// See [postureFactsRevision].
  final int factsRevision;

  const DevicePostureFacts({
    required this.os,
    required this.clientVersion,
    required this.collectedAt,
    this.factsRevision = postureFactsRevision,
    this.osVersion,
    this.osName,
    this.diskEncrypted,
    this.screenLockEnabled,
    this.deviceIntegrity,
    this.securityPatchDate,
    this.mdmEnrolled,
    this.developerOptionsEnabled,
    this.adbEnabled,
    this.customCheckResults = const [],
    this.edrAgents = const [],
    this.windowsAvProducts = const [],
    this.catalogVersion,
    this.avSignatureAgeDays,
    this.catalogDigest,
  });

  /// Facts a phone cannot report reliably are never sent: kernel, firewall,
  /// antivirus and domain do not apply, and neither iOS nor Android tells an
  /// app when the last update was installed (Android's patch level date is
  /// sent instead).
  Map<String, dynamic> toJson() => {
    'os': os.wire,
    'client_version': clientVersion,
    'collected_at': collectedAt,
    'facts_revision': factsRevision,
    'os_version': ?osVersion,
    'os_name': ?osName,
    'disk_encrypted': ?diskEncrypted,
    'screen_lock_enabled': ?screenLockEnabled,
    'device_integrity': ?deviceIntegrity,
    'security_patch_date': ?securityPatchDate,
    'mdm_enrolled': ?mdmEnrolled,
    'developer_options_enabled': ?developerOptionsEnabled,
    'adb_enabled': ?adbEnabled,
    if (customCheckResults.isNotEmpty)
      'custom_check_results':
          customCheckResults.map((r) => r.toJson()).toList(),
    if (edrAgents.isNotEmpty)
      'edr_agents': edrAgents.map((a) => a.toJson()).toList(),
    if (windowsAvProducts.isNotEmpty)
      'windows_av_products': windowsAvProducts.map((w) => w.toJson()).toList(),
    'catalog_version': ?catalogVersion,
    'av_signature_age_days': ?avSignatureAgeDays,
    'catalog_digest': ?catalogDigest,
  };
}

/// What the platform reported, before validation. Every field may be missing.
class PostureProbes {
  final PostureOs os;
  final String? osVersion;
  final String? clientVersion;

  /// Android `KeyguardManager.isDeviceSecure()`, iOS passcode set
  /// (`LAContext.canEvaluatePolicy(.deviceOwnerAuthentication)`).
  final bool? deviceSecure;

  /// Android `DevicePolicyManager.getStorageEncryptionStatus()`.
  final int? androidEncryptionStatus;
  final String? androidSecurityPatch;

  /// Android: an active admin of this device is its device owner or the
  /// profile owner of this (work) profile (`DevicePolicyManager`). iOS: a
  /// managed app configuration (`com.apple.configuration.managed`) is present.
  final bool? managed;

  /// Android `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED`.
  final bool? developerOptions;

  /// Android `Settings.Global.ADB_ENABLED`.
  final bool? adb;

  /// Pre-evaluated custom check results when probes were requested.
  final List<PostureCustomCheckResult> customCheckResults;
  final String? catalogDigest;

  const PostureProbes({
    required this.os,
    this.osVersion,
    this.clientVersion,
    this.deviceSecure,
    this.androidEncryptionStatus,
    this.androidSecurityPatch,
    this.managed,
    this.developerOptions,
    this.adb,
    this.customCheckResults = const [],
    this.catalogDigest,
  });
}

/// `DevicePolicyManager.ENCRYPTION_STATUS_*`.
abstract final class AndroidEncryptionStatus {
  static const int unsupported = 0;
  static const int inactive = 1;
  static const int activating = 2;
  static const int active = 3;
  static const int activeDefaultKey = 4;
  static const int activePerUser = 5;
}

/// Storage encryption as the platform reports it.
///
/// - Android: active (3) and file-based per-user (5) are encrypted; encryption
///   with the default key (4, no lock screen credential), inactive and
///   unsupported are not; anything else is unknown. Without a secure lock
///   screen the keys are not protected by a user secret (file-based encryption
///   still reports 5), so a device known to have no lock screen is reported as
///   not encrypted.
/// - iOS: storage is always encrypted in hardware, and Data Protection keys are
///   bound to the passcode, so files are protected exactly when a passcode is
///   set.
bool? diskEncryptedFrom(PostureProbes probes) => switch (probes.os) {
  PostureOs.android => switch (probes.androidEncryptionStatus) {
    AndroidEncryptionStatus.active ||
    AndroidEncryptionStatus.activePerUser => probes.deviceSecure != false,
    AndroidEncryptionStatus.unsupported ||
    AndroidEncryptionStatus.inactive ||
    AndroidEncryptionStatus.activeDefaultKey => false,
    _ => null,
  },
  PostureOs.ios => probes.deviceSecure,
  _ => null,
};

/// Builds the facts sent to Core from what the platform reported.
DevicePostureFacts buildPostureFacts(PostureProbes probes, DateTime now) {
  final version = normalizeOsVersion(probes.osVersion);
  final osName = switch (probes.os) {
    PostureOs.android => version == null ? 'Android' : 'Android $version',
    PostureOs.ios => version == null ? 'iOS' : 'iOS $version',
    _ => null,
  };
  return DevicePostureFacts(
    os: probes.os,
    osVersion: version,
    osName: _cleanString(osName),
    clientVersion: _cleanString(probes.clientVersion) ?? '0.0.0',
    diskEncrypted: diskEncryptedFrom(probes),
    screenLockEnabled: probes.deviceSecure,
    // Verified boot cannot be read without Play Integrity; left unknown.
    deviceIntegrity: null,
    securityPatchDate: probes.os == PostureOs.android
        ? normalizePatchDate(probes.androidSecurityPatch)
        : null,
    mdmEnrolled: probes.os == PostureOs.android || probes.os == PostureOs.ios
        ? probes.managed
        : null,
    // iOS has no developer options an app can read (Developer Mode is not
    // exposed), so they are only reported on Android.
    developerOptionsEnabled: probes.os == PostureOs.android
        ? probes.developerOptions
        : null,
    adbEnabled: probes.os == PostureOs.android ? probes.adb : null,
    customCheckResults: probes.customCheckResults,
    catalogDigest: probes.catalogDigest,
    collectedAt: now.toUtc().millisecondsSinceEpoch ~/ 1000,
  );
}

const postureRejectedCode = 'posture_rejected';
const postureRejectedPrefix = 'Device posture check failed';

/// Core refused the device for its posture. [reasons] lists the failed checks.
class PostureRejectedException implements Exception {
  final String reasons;

  const PostureRejectedException(this.reasons);

  String get userMessage => reasons.isEmpty
      ? 'This device does not meet the location\'s security requirements.'
      : 'This device does not meet the location\'s security requirements: '
            '$reasons.';

  @override
  String toString() => 'PostureRejectedException: $reasons';
}

/// A 403 with `code: posture_rejected`, or (older Edge) a message starting
/// with the posture prefix.
bool isPostureRejection(int? status, Object? body) {
  if (status != 403 || body is! Map) return false;
  final code = body['code'];
  final message = body['error'];
  return code == postureRejectedCode ||
      (message is String && message.startsWith(postureRejectedPrefix));
}

/// "Device posture check failed: a; b" → "a, b". Capped, control characters
/// removed, since it is shown to the user.
String postureRejectionReasons(Object? body) {
  final message = body is Map ? body['error'] : null;
  if (message is! String) return '';
  var rest = message;
  if (rest.startsWith(postureRejectedPrefix)) {
    rest = rest.substring(postureRejectedPrefix.length);
    rest = rest.replaceFirst(RegExp(r'^\s*:\s*'), '');
  }
  final reasons = rest
      .split(';')
      .map((part) => part.replaceAll(RegExp(r'[\x00-\x1F\x7F]'), '').trim())
      .where((part) => part.isNotEmpty)
      .join(', ');
  return reasons.length > 512 ? '${reasons.substring(0, 512)}…' : reasons;
}
