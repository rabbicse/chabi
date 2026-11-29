import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'auth_session.dart';

/// Keeps the refresh token in the iOS Keychain (this device only, readable
/// while it is unlocked) or encrypted with an Android Keystore key.
class SecureTokenStore implements RefreshTokenStore {
  static const _key = 'chabi-refresh-token';
  static const _storage = FlutterSecureStorage(
    iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device),
  );

  @override
  Future<String?> load() => _storage.read(key: _key);

  @override
  Future<void> save(String token) => _storage.write(key: _key, value: token);

  @override
  Future<void> clear() => _storage.delete(key: _key);
}
