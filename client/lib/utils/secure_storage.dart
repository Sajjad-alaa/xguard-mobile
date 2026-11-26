import 'dart:convert';
import 'dart:io';

import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';
import 'package:mobile/data/proxy/mfa.dart';
import 'package:mobile/logging.dart';
import 'package:mobile/utils/keychain.dart';

class UserCanceledAuth implements Exception {
  const UserCanceledAuth();
}

String getErrorMessageFromBiometricsException(Object e) {
  if (e is LocalAuthException) {
    talker.error("Biometrics check failed with code: ${e.code}");
    switch (e.code) {
      case LocalAuthExceptionCode.noBiometricHardware:
        return "Device is not supported or is busy.";
      case LocalAuthExceptionCode.noBiometricsEnrolled:
      case LocalAuthExceptionCode.noCredentialsSet:
        return "Biometrics auth is not configured on the device.";
      case LocalAuthExceptionCode.biometricLockout:
      case LocalAuthExceptionCode.temporaryLockout:
        return "Biometrics auth is temporarily locked.";
      default:
        return "Unknown error: ${e.description ?? 'No description'}";
    }
  }
  if (e is PlatformException) {
    talker.error(
      "Biometrics check failed with PlatformException code: ${e.code}",
    );
    return "Platform error: ${e.message ?? 'Unknown error'}";
  }
  talker.error("Biometrics check failed with unexpected error: $e");
  return "Unknown error";
}

String signChallenge(String challenge, String privateKey) {
  final List<int> decodedKey = base64.decode(privateKey).toList();
  final private = ed.PrivateKey(decodedKey);
  final signed = ed.sign(private, utf8.encode(challenge));
  return base64.encode(signed.toList());
}

SecureInstanceStorage _generateInstanceStorage() {
  final keyPair = ed.generateKey();
  final privateKey = base64.encode(keyPair.privateKey.bytes);
  final publicKey = base64.encode(keyPair.publicKey.bytes);
  return SecureInstanceStorage(privateKey: privateKey, publicKey: publicKey);
}

bool _isBiometricCancel(PlatformException e) {
  final haystack = '${e.code} ${e.message ?? ''}'.toLowerCase();
  return haystack.contains('cancel') ||
      haystack.contains('usercancel') ||
      haystack.contains('-128') ||
      haystack.contains('biometric_cancelled') ||
      haystack.contains('error_user_canceled') ||
      haystack.contains('error_negative_button');
}

Future<SecureInstanceStorage> createBiometricStorage(
  String storageKey, {
  String? prompt,
}) async {
  final reason = prompt ?? "Authenticate to proceed";
  // On non-Android platforms (iOS), Keychain ACL gates reads rather than writes,
  // so verify biometrics upfront via LocalAuthentication before storing the key.
  if (!Platform.isAndroid) {
    final auth = LocalAuthentication();
    if (!await auth.authenticate(
      localizedReason: reason,
      biometricOnly: true,
    )) {
      throw const UserCanceledAuth();
    }
  }
  final instanceStorage = _generateInstanceStorage();
  final serializedStorage = jsonEncode(instanceStorage.toJson());
  try {
    await biometricSecureStorage.write(
      key: storageKey,
      value: serializedStorage,
      iOptions: biometricIosOptions,
      aOptions: biometricAndroidOptions(prompt: reason),
    );
  } on PlatformException catch (e) {
    if (_isBiometricCancel(e)) {
      throw const UserCanceledAuth();
    }
    rethrow;
  }
  try {
    await secureStorage.delete(key: storageKey);
  } catch (e) {
    talker.warning("Failed to clear legacy biometric storage entry: $e");
  }
  return instanceStorage;
}

Future<SecureInstanceStorage> getBiometricInstanceStorage(
  String storageKey, {
  String? prompt,
}) async {
  final message = prompt ?? "Authenticate to connect";
  String? storeRawData;
  try {
    storeRawData = await biometricSecureStorage.read(
      key: storageKey,
      iOptions: biometricIosOptions,
      aOptions: biometricAndroidOptions(prompt: message),
    );
  } on PlatformException catch (e) {
    if (_isBiometricCancel(e)) {
      throw const UserCanceledAuth();
    }
    rethrow;
  }
  if (storeRawData != null) {
    return SecureInstanceStorage.fromJson(jsonDecode(storeRawData));
  }

  // Legacy migration fallback for keys stored before keystore access control.
  final legacyRaw = await secureStorage.read(key: storageKey);
  if (legacyRaw == null) {
    throw Exception("Instance storage not found");
  }
  final auth = LocalAuthentication();
  if (!await auth.authenticate(localizedReason: message, biometricOnly: true)) {
    throw const UserCanceledAuth();
  }
  try {
    await biometricSecureStorage.write(
      key: storageKey,
      value: legacyRaw,
      iOptions: biometricIosOptions,
      aOptions: biometricAndroidOptions(prompt: message),
    );
    await secureStorage.delete(key: storageKey);
  } on PlatformException catch (e) {
    if (_isBiometricCancel(e)) {
      throw const UserCanceledAuth();
    }
    talker.warning("Failed to migrate legacy biometric key to keystore ACL: $e");
  }
  return SecureInstanceStorage.fromJson(jsonDecode(legacyRaw));
}
