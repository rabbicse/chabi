import 'dart:convert';

import 'package:http/http.dart' as http;

import 'models.dart';
import 'pkce.dart';

/// The calls `AuthSession` needs; an interface so tests can replace the network.
abstract interface class AuthApi {
  Future<void> register(String name, String email, String password);
  Future<Tokens> signIn(String email, String password);
  Future<Tokens> refresh(String refreshToken);
  Future<Profile> profile(String accessToken);
  Future<void> signOut(String refreshToken);
}

class ChabiApi implements AuthApi {
  ChabiApi(this._config, {http.Client? client}) : _http = client ?? http.Client();

  final Configuration _config;
  final http.Client _http;

  @override
  Future<void> register(String name, String email, String password) async {
    await _send(_json('/api/v1/auth/register', {
      'client_id': _config.clientId,
      'email': email,
      'password': password,
      if (name.isNotEmpty) 'name': name,
    }));
  }

  /// The authorization code flow with PKCE, in two calls.
  @override
  Future<Tokens> signIn(String email, String password) async {
    final pkce = Pkce();
    final state = randomString();
    final body = await _send(_json('/api/v1/oauth/authorize', {
      'client_id': _config.clientId,
      'redirect_uri': _config.redirectUri,
      'response_type': 'code',
      'state': state,
      'code_challenge': pkce.challenge,
      'code_challenge_method': 'S256',
      'email': email,
      'password': password,
    }));
    final code = _parse(body, (json) {
      final data = json['data'] as Map<String, dynamic>;
      // state ties the answer to this request; iss (RFC 9207) names the server.
      if (data['state'] != state || data['iss'] != _config.issuer) {
        throw InvalidResponseException();
      }
      return data['code'] as String;
    });
    return _token({
      'grant_type': 'authorization_code',
      'code': code,
      'redirect_uri': _config.redirectUri,
      'code_verifier': pkce.verifier,
    });
  }

  @override
  Future<Tokens> refresh(String refreshToken) =>
      _token({'grant_type': 'refresh_token', 'refresh_token': refreshToken});

  @override
  Future<Profile> profile(String accessToken) async {
    final request = http.Request('GET', _endpoint('/api/v1/users/me'))
      ..headers['Authorization'] = 'Bearer $accessToken';
    return _parse(await _send(request), (json) {
      final data = json['data'] as Map<String, dynamic>;
      return Profile(
        id: data['id'] as String,
        email: data['email'] as String,
        name: data['name'] as String?,
        roles: List<String>.from(data['roles'] as List? ?? const []),
        permissions: List<String>.from(data['permissions'] as List? ?? const []),
      );
    });
  }

  @override
  Future<void> signOut(String refreshToken) async {
    await _send(_json('/api/v1/auth/logout', {
      'client_id': _config.clientId,
      'refresh_token': refreshToken,
    }));
  }

  Uri _endpoint(String path) => _config.url.resolve(path);

  http.Request _json(String path, Map<String, String> body) =>
      http.Request('POST', _endpoint(path))
        ..headers['Content-Type'] = 'application/json'
        ..body = jsonEncode(body);

  /// The token endpoint speaks standard OAuth 2.0: a form in, plain JSON out.
  Future<Tokens> _token(Map<String, String> fields) async {
    final request = http.Request('POST', _endpoint('/api/v1/oauth/token'))
      ..bodyFields = {...fields, 'client_id': _config.clientId};
    return _parse(
      await _send(request),
      (json) => Tokens(
        accessToken: json['access_token'] as String,
        refreshToken: json['refresh_token'] as String,
        expiresAt: DateTime.now().add(Duration(seconds: json['expires_in'] as int)),
      ),
    );
  }

  Future<String> _send(http.Request request) async {
    // Chabi never redirects. Following one could resend a token elsewhere.
    request.followRedirects = false;
    final response = await _http
        .send(request)
        .then(http.Response.fromStream)
        .timeout(const Duration(seconds: 15));
    final body = utf8.decode(response.bodyBytes, allowMalformed: true);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw ChabiException(response.statusCode, errorCode(body));
    }
    return body;
  }

  T _parse<T>(String body, T Function(Map<String, dynamic>) read) {
    try {
      return read(jsonDecode(body) as Map<String, dynamic>);
    } on FormatException {
      // Its message can quote the response, which may hold tokens.
      throw InvalidResponseException();
    } on TypeError {
      throw InvalidResponseException();
    }
  }
}

/// Chabi's API answers {"error": {"code": …}}; the token endpoint {"error": "…"}.
String errorCode(String body) {
  try {
    return switch (jsonDecode(body)) {
      {'error': {'code': final String code}} => code,
      {'error': final String code} => code,
      _ => 'unexpected_response',
    };
  } on FormatException {
    return 'unexpected_response';
  }
}
