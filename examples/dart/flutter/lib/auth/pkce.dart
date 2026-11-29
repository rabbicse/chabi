import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

/// A one-time secret for a single sign-in (RFC 7636). Only its SHA-256, the
/// challenge, is sent with the credentials; the verifier redeems the code.
class Pkce {
  Pkce([String? verifier]) : verifier = verifier ?? randomString();

  final String verifier;
  String get challenge => _base64Url(sha256.convert(utf8.encode(verifier)).bytes);
}

/// 32 bytes from a secure generator, base64url-encoded (43 characters).
String randomString() {
  final random = Random.secure();
  return _base64Url(List.generate(32, (_) => random.nextInt(256)));
}

String _base64Url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
