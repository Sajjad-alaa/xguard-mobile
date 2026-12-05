// The pure part of a FIDO2 VPN MFA assertion: what goes to the security key
// and what comes back. No platform calls, so all of it is unit tested.
//
// The key signs `authenticatorData || SHA-256(clientData)`. XGuard Core does not
// receive the client data for an assertion; it rebuilds the same canonical JSON
// from the challenge it issued and its own origin. The bytes built here must be
// identical to Core's `fido2::client_data_json` and to the desktop client's
// `security_key::protocol::client_data_json`.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// The WebAuthn limit for a credential ID.
const int maxCredentialIdLength = 1023;

/// More credentials than any user registers; bounds what an Edge can make the
/// app send to a key.
const int maxCredentialIds = 32;

/// Core issues 32-byte challenges (43 base64url characters).
const int minChallengeLength = 16;
const int maxChallengeLength = 128;

/// CTAP2 limits for a PIN: at least 4 code points, at most 63 bytes of UTF-8.
const int minPinCodePoints = 4;
const int maxPinBytes = 63;

/// Length of the RP ID hash at the start of the authenticator data, plus the
/// flags byte and the 4-byte signature counter.
const int minAuthenticatorDataLength = 37;

class Fido2ProtocolException implements Exception {
  final String message;

  const Fido2ProtocolException(this.message);

  @override
  String toString() => 'Fido2ProtocolException: $message';
}

/// Which ceremony client data is for.
enum ClientDataType {
  create('webauthn.create'),
  get('webauthn.get');

  final String wire;

  const ClientDataType(this.wire);
}

/// Canonical client data:
/// `{"type":…,"challenge":…,"origin":…,"crossOrigin":false}`, with the values
/// quoted as JSON strings (the same escaping as serde_json for every string a
/// Rust `&str` can hold).
Uint8List clientDataJson(
  ClientDataType type,
  String challenge,
  String origin,
) {
  final json =
      '{"type":${jsonEncode(type.wire)},'
      '"challenge":${jsonEncode(challenge)},'
      '"origin":${jsonEncode(origin)},'
      '"crossOrigin":false}';
  return Uint8List.fromList(utf8.encode(json));
}

/// `SHA-256(clientData)`, the value handed to the key with CTAP2.
Uint8List clientDataHash(
  ClientDataType type,
  String challenge,
  String origin,
) => Uint8List.fromList(
  sha256.convert(clientDataJson(type, challenge, origin)).bytes,
);

/// Two-label public suffixes matching the desktop client (`proxy.rs`).
const Set<String> _twoLabelPublicSuffixes = {
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.nz',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.cn',
  'com.mx',
  'co.in',
  'co.za',
  'com.sg',
  'com.hk',
  'com.tw',
  'com.tr',
  'com.ar',
  'co.kr',
  'com.pl',
  'com.ua',
  'com.my',
  'com.ph',
  'co.id',
  'co.il',
  'com.eg',
  'com.sa',
  'com.ae',
  'com.ng',
  'com.pk',
  'com.vn',
  'co.th',
};

String _normalizeHost(String host) {
  var h = host.trim().toLowerCase().replaceAll(RegExp(r'\.+$'), '');
  if (h.startsWith('[') && h.endsWith(']') && h.length >= 2) {
    h = h.substring(1, h.length - 1);
  }
  return h;
}

bool _isLoopbackHost(String normalizedHost) {
  if (normalizedHost == 'localhost') return true;
  final addr = InternetAddress.tryParse(normalizedHost);
  return addr != null && addr.isLoopback;
}

String? _registrableDomain(String normalizedHost) {
  if (normalizedHost.isEmpty ||
      _isIpAddress(normalizedHost) ||
      !_asciiDomain.hasMatch(normalizedHost)) {
    return null;
  }
  if (normalizedHost == 'localhost') return 'localhost';
  final labels = normalizedHost
      .split('.')
      .where((l) => l.isNotEmpty)
      .toList(growable: false);
  if (labels.length < 2) return null;
  final lastTwo = '${labels[labels.length - 2]}.${labels.last}';
  if (_twoLabelPublicSuffixes.contains(lastTwo)) {
    if (labels.length < 3) return null;
    return '${labels[labels.length - 3]}.$lastTwo';
  }
  return lastTwo;
}

/// Returns `true` when [a] and [b] share the same registrable domain (eTLD+1),
/// treating loopback hosts equivalently and requiring exact equality for IPs.
/// Rejects bare public suffixes (`co.uk`) and single-label non-localhost hosts.
bool sameRegistrableDomain(Uri a, Uri b) {
  final hostA = _normalizeHost(a.host);
  final hostB = _normalizeHost(b.host);
  if (hostA.isEmpty || hostB.isEmpty) return false;
  if (_isLoopbackHost(hostA) && _isLoopbackHost(hostB)) return true;
  if (_isIpAddress(hostA) || _isIpAddress(hostB)) return hostA == hostB;
  final regA = _registrableDomain(hostA);
  final regB = _registrableDomain(hostB);
  return regA != null && regA == regB;
}

/// Normalizes a host the user confirmed (`Core.Corp.Example.` ->
/// `core.corp.example`).
String normalizeConfirmedHost(String host) => _normalizeHost(host);

/// The FIDO2 relying party ID (host) for an instance, bound to exactly what
/// the user chose. Mirrors `fido2_rp_host` in the desktop client's
/// `core/src/proxy.rs`, with the same test vectors:
/// - the instance (Core) host equals the Edge host the user entered or
///   confirmed ([proxyUrl]), or
/// - it equals the host the user explicitly confirmed on the enrollment
///   screen ([confirmedHost]), for deployments where Core and Edge differ.
///
/// Other hosts are refused, including other hosts of the same registrable
/// domain. Both URLs must be HTTPS (or HTTP to loopback), and the relying
/// party must be a domain name.
String fido2RpHost(
  String instanceUrl,
  String proxyUrl, {
  String? confirmedHost,
}) {
  final instanceUri = _parseValidatedHttpOrigin(instanceUrl, 'instance');
  final proxyUri = _parseValidatedHttpOrigin(proxyUrl, 'enrolled server');
  final host = _normalizeHost(instanceUri.host);
  final proxyHost = _normalizeHost(proxyUri.host);
  if (_isIpAddress(host) || !_asciiDomain.hasMatch(host)) {
    throw const Fido2ProtocolException('the instance URL has no domain name');
  }
  if (host == proxyHost ||
      (_isLoopbackHost(host) && _isLoopbackHost(proxyHost)) ||
      (confirmedHost != null && _normalizeHost(confirmedHost) == host)) {
    return host;
  }
  throw const Fido2ProtocolException(
    'security keys are bound to the server you enrolled with; the instance '
    'host was not confirmed at enrollment',
  );
}

/// The instance host the user must confirm at enrollment before security
/// keys may be used for it (it differs from the Edge host they entered);
/// `null` when the hosts match or a URL is not trusted HTTP(S).
String? fido2HostToConfirm(String instanceUrl, String proxyUrl) {
  try {
    fido2RpHost(instanceUrl, proxyUrl);
    return null;
  } on Fido2ProtocolException {
    try {
      final host = _normalizeHost(Uri.parse(instanceUrl.trim()).host);
      fido2RpHost(instanceUrl, proxyUrl, confirmedHost: host);
      return host;
    } on Fido2ProtocolException {
      return null;
    } on FormatException {
      return null;
    }
  }
}

Uri _parseValidatedHttpOrigin(String rawUrl, String label) {
  final Uri uri;
  try {
    uri = Uri.parse(rawUrl.trim());
  } on FormatException {
    throw Fido2ProtocolException('the $label URL is invalid');
  }
  if (uri.userInfo.isNotEmpty) {
    throw Fido2ProtocolException(
      'the $label URL must not contain credentials',
    );
  }
  if (uri.scheme != 'https' && uri.scheme != 'http') {
    throw Fido2ProtocolException('the $label URL is not HTTP(S)');
  }
  final host = _normalizeHost(uri.host);
  if (uri.scheme == 'http' && !_isLoopbackHost(host)) {
    throw Fido2ProtocolException('the $label URL must use HTTPS');
  }
  if (host.isEmpty) {
    throw Fido2ProtocolException('the $label URL has no host');
  }
  return uri;
}

/// The relying party and origin of an XGuard instance: its domain and its URL's
/// origin. Always derived from the instance URL the device enrolled with, never
/// from anything Edge sends, so a key only ever signs for that instance.
class RelyingParty {
  final String id;
  final String origin;

  const RelyingParty({required this.id, required this.origin});

  factory RelyingParty.forInstance(String instanceUrl) {
    final uri = _parseValidatedHttpOrigin(instanceUrl, 'instance');
    final host = _normalizeHost(uri.host);
    if (host.isEmpty || _isIpAddress(host)) {
      throw const Fido2ProtocolException(
        'the instance URL has no domain name',
      );
    }
    // Rust's URL parser turns international names into punycode; this one does
    // not, so such a name would not match what Core expects.
    if (!_asciiDomain.hasMatch(host)) {
      throw const Fido2ProtocolException(
        'the instance domain is not an ASCII host name',
      );
    }
    final defaultPort = uri.scheme == 'https' ? 443 : 80;
    final origin = uri.hasPort && uri.port != defaultPort
        ? '${uri.scheme}://$host:${uri.port}'
        : '${uri.scheme}://$host';
    return RelyingParty(id: host, origin: origin);
  }

  /// Derives the relying party from [instanceUrl], bound to exactly the host
  /// the user enrolled with ([proxyUrl]) or the instance host the user
  /// confirmed at enrollment ([confirmedHost]); see [fido2RpHost].
  factory RelyingParty.forInstanceWithProxy(
    String instanceUrl,
    String proxyUrl, {
    String? confirmedHost,
  }) {
    final rp = RelyingParty.forInstance(instanceUrl);
    final host = fido2RpHost(
      instanceUrl,
      proxyUrl,
      confirmedHost: confirmedHost,
    );
    if (rp.id != host) {
      throw const Fido2ProtocolException(
        'the relying party differs from the enrolled server',
      );
    }
    return rp;
  }

  @override
  bool operator ==(Object other) =>
      other is RelyingParty && other.id == id && other.origin == origin;

  @override
  int get hashCode => Object.hash(id, origin);

  @override
  String toString() => 'RelyingParty($id, $origin)';
}

final _asciiDomain = RegExp(
  r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$',
);

/// URL parsers following WHATWG (as Rust's does) read a host whose last label
/// is a number as an IPv4 address, so such hosts are refused here too.
bool _isIpAddress(String host) {
  if (InternetAddress.tryParse(host) != null) return true;
  if (host.startsWith('[')) return true;
  final labels = host.split('.').where((label) => label.isNotEmpty);
  if (labels.isEmpty) return false;
  final last = labels.last;
  return RegExp(r'^(0x[0-9a-f]*|[0-9]+)$').hasMatch(last);
}

final _base64Url = RegExp(r'^[A-Za-z0-9_-]+$');

/// Checks that a challenge is plain base64url of a sensible length.
void validateChallenge(String challenge) {
  if (challenge.length < minChallengeLength ||
      challenge.length > maxChallengeLength ||
      !_base64Url.hasMatch(challenge)) {
    throw const Fido2ProtocolException('the challenge is not base64url');
  }
}

Uint8List _decodeCredentialId(String id) {
  final trimmed = id.replaceFirst(RegExp(r'=+$'), '');
  if (trimmed.isEmpty || !_base64Url.hasMatch(trimmed)) {
    throw const Fido2ProtocolException('a credential ID is not base64url');
  }
  final Uint8List bytes;
  try {
    bytes = base64Url.decode(base64Url.normalize(trimmed));
  } on FormatException {
    throw const Fido2ProtocolException('a credential ID is not base64url');
  }
  if (bytes.isEmpty || bytes.length > maxCredentialIdLength) {
    throw const Fido2ProtocolException(
      'a credential ID has an invalid length',
    );
  }
  return bytes;
}

class NoCredentialsOffered extends Fido2ProtocolException {
  const NoCredentialsOffered()
    : super('the server offered no security key credentials');
}

/// Decodes the base64url credential IDs offered for an assertion.
List<Uint8List> decodeCredentialIds(List<String> ids) {
  if (ids.isEmpty) throw const NoCredentialsOffered();
  if (ids.length > maxCredentialIds) {
    throw const Fido2ProtocolException('too many credential IDs');
  }
  return ids.map(_decodeCredentialId).toList(growable: false);
}

/// Why a PIN cannot be sent to a key.
enum PinProblem { missing, tooShort, tooLong }

/// Null when the PIN can be handed to the key.
PinProblem? checkPin(String? pin) {
  if (pin == null || pin.isEmpty) return PinProblem.missing;
  if (pin.runes.length < minPinCodePoints) return PinProblem.tooShort;
  if (utf8.encode(pin).length > maxPinBytes) return PinProblem.tooLong;
  return null;
}

/// Everything the key needs for one assertion, checked before the key is asked.
class AssertionRequest {
  final RelyingParty relyingParty;
  final String challenge;
  final List<Uint8List> credentialIds;
  final Uint8List clientDataHash;

  const AssertionRequest._({
    required this.relyingParty,
    required this.challenge,
    required this.credentialIds,
    required this.clientDataHash,
  });

  factory AssertionRequest.build({
    required String instanceUrl,
    required String proxyUrl,
    String? confirmedHost,
    required String challenge,
    required List<String> credentialIds,
  }) {
    final rp = RelyingParty.forInstanceWithProxy(
      instanceUrl,
      proxyUrl,
      confirmedHost: confirmedHost,
    );
    validateChallenge(challenge);
    final ids = decodeCredentialIds(credentialIds);
    return AssertionRequest._(
      relyingParty: rp,
      challenge: challenge,
      credentialIds: ids,
      clientDataHash: Uint8List.fromList(
        sha256
            .convert(clientDataJson(ClientDataType.get, challenge, rp.origin))
            .bytes,
      ),
    );
  }
}

/// Checks what the key returned before it goes to Edge: the authenticator data
/// must be for this relying party (its first 32 bytes are SHA-256 of the RP ID)
/// and the credential must be one of those offered.
void checkAssertion({
  required AssertionRequest request,
  required List<int> authenticatorData,
  required List<int> signature,
  required List<int> credentialId,
}) {
  if (authenticatorData.length < minAuthenticatorDataLength ||
      authenticatorData.length > 1024) {
    throw const Fido2ProtocolException(
      'the security key returned malformed authenticator data',
    );
  }
  if (signature.isEmpty || signature.length > 512) {
    throw const Fido2ProtocolException(
      'the security key returned a malformed signature',
    );
  }
  final flags = authenticatorData[32];
  if (flags & _userPresent == 0 || flags & _userVerified == 0) {
    throw const Fido2ProtocolException(
      'the security key did not verify the user',
    );
  }
  final rpIdHash = sha256.convert(utf8.encode(request.relyingParty.id)).bytes;
  for (var i = 0; i < 32; i++) {
    if (authenticatorData[i] != rpIdHash[i]) {
      throw const Fido2ProtocolException(
        'the security key signed for another site',
      );
    }
  }
  final offered = request.credentialIds.any(
    (id) => _sameBytes(id, credentialId),
  );
  if (!offered) {
    throw const Fido2ProtocolException(
      'the security key used a credential that was not offered',
    );
  }
}

const int _userPresent = 0x01;
const int _userVerified = 0x04;

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
