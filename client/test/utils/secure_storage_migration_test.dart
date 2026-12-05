import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/utils/secure_storage.dart';

void main() {
  final legacy = jsonEncode({'private_key': 'cHJpdg==', 'public_key': 'cHVi'});

  group('legacy biometric key migration', () {
    test('returns the key only as read back through the keystore', () async {
      String? gated;
      var deleted = false;
      final storage = await migrateLegacyBiometricKey(
        readLegacy: () async => legacy,
        writeGated: (value) async => gated = value,
        readGated: () async => gated,
        deleteLegacy: () async => deleted = true,
      );
      expect(storage.privateKey, 'cHJpdg==');
      expect(deleted, isTrue);
    });

    // Attack: a hooked app skips the authentication. Without a successful
    // keystore-gated read nothing is returned and the legacy copy stays.
    test('refuses when the keystore read is not authorized', () async {
      var deleted = false;
      await expectLater(
        migrateLegacyBiometricKey(
          readLegacy: () async => legacy,
          writeGated: (_) async {},
          readGated: () async =>
              throw PlatformException(code: 'AuthenticationFailed'),
          deleteLegacy: () async => deleted = true,
        ),
        throwsA(isA<PlatformException>()),
      );
      await expectLater(
        migrateLegacyBiometricKey(
          readLegacy: () async => legacy,
          writeGated: (_) async {},
          readGated: () async => null,
          deleteLegacy: () async => deleted = true,
        ),
        throwsA(isA<Exception>()),
      );
      expect(deleted, isFalse);
    });

    test('a cancelled keystore prompt is a cancel, not an error', () async {
      await expectLater(
        migrateLegacyBiometricKey(
          readLegacy: () async => legacy,
          writeGated: (_) async =>
              throw PlatformException(code: 'biometric_cancelled'),
          readGated: () async => legacy,
          deleteLegacy: () async {},
        ),
        throwsA(isA<UserCanceledAuth>()),
      );
    });

    test('no legacy key: nothing to migrate', () async {
      await expectLater(
        migrateLegacyBiometricKey(
          readLegacy: () async => null,
          writeGated: (_) async => fail('must not write'),
          readGated: () async => fail('must not read'),
          deleteLegacy: () async {},
        ),
        throwsA(isA<Exception>()),
      );
    });
  });
}
