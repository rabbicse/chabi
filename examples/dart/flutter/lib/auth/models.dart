/// There is deliberately no client secret: anything shipped in an app can be
/// extracted from it. Plain HTTP is accepted only for this machine and for
/// 10.0.2.2, the Android emulator's name for the machine it runs on.
class Configuration {
  Configuration({
    required String url,
    required this.issuer,
    required this.clientId,
    required this.redirectUri,
  }) : url = _checkUrl(url) {
    if (clientId.isEmpty) {
      throw const ConfigurationException('CHABI_CLIENT_ID is not set');
    }
  }

  final Uri url;
  final String issuer;
  final String clientId;
  final String redirectUri;

  static Uri _checkUrl(String value) {
    const local = {'localhost', '127.0.0.1', '10.0.2.2'};
    final url = Uri.tryParse(value);
    if (url == null ||
        url.host.isEmpty ||
        url.userInfo.isNotEmpty ||
        !(url.isScheme('https') ||
            (url.isScheme('http') && local.contains(url.host)))) {
      throw const ConfigurationException(
        'CHABI_URL must use https (http is allowed for localhost and the emulator)',
      );
    }
    return url;
  }
}

class Tokens {
  const Tokens({
    required this.accessToken,
    required this.refreshToken,
    required this.expiresAt,
  });

  final String accessToken;
  final String refreshToken;
  final DateTime expiresAt;
}

class Profile {
  const Profile({
    required this.id,
    required this.email,
    this.name,
    this.roles = const [],
    this.permissions = const [],
  });

  final String id;
  final String email;
  final String? name;
  final List<String> roles;
  final List<String> permissions;
}

class ConfigurationException implements Exception {
  const ConfigurationException(this.message);
  final String message;
}

/// An error answered by Chabi. [code] is stable; show messages based on it.
class ChabiException implements Exception {
  const ChabiException(this.status, this.code);
  final int status;
  final String code;

  @override
  String toString() => 'Chabi answered $status $code';
}

/// The session has ended; the user has to sign in again.
class SignedOutException implements Exception {}

/// The answer was malformed, or did not belong to this sign-in.
class InvalidResponseException implements Exception {}
