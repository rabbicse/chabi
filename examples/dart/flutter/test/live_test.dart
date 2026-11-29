import 'dart:io';

import 'package:chabi_demo/auth/chabi_api.dart';
import 'package:chabi_demo/auth/models.dart';
import 'package:chabi_demo/auth/pkce.dart';
import 'package:flutter_test/flutter_test.dart';

/// Runs against a real Chabi prepared by examples/setup.sh:
///   set -a; . examples/.env; set +a; CHABI_LIVE_TEST=1 flutter test
void main() {
  final env = Platform.environment;
  Matcher fails(int status, String code) => throwsA(
        isA<ChabiException>()
            .having((e) => e.status, 'status', status)
            .having((e) => e.code, 'code', code),
      );

  test(
    'sign up, sign in, refresh and sign out',
    () async {
      final api = ChabiApi(Configuration(
        url: env['CHABI_URL']!,
        issuer: env['CHABI_ISSUER']!,
        clientId: env['CHABI_PKCE_CLIENT_ID']!,
        redirectUri: env['CHABI_PKCE_REDIRECT_URI']!,
      ));
      final email = 'flutter-${randomString().toLowerCase()}@example.com';
      final password = randomString();
      await api.register('Ada', email, password);

      await expectLater(
        api.signIn(email, 'wrong $password'),
        fails(401, 'invalid_credentials'),
      );
      final first = await api.signIn(email, password);
      final profile = await api.profile(first.accessToken);
      expect((profile.email, profile.name), (email, 'Ada'));

      final second = await api.refresh(first.refreshToken);
      expect(second.refreshToken, isNot(first.refreshToken));
      await api.signOut(second.refreshToken);
      await expectLater(api.refresh(second.refreshToken), fails(400, 'invalid_grant'));
    },
    skip: env['CHABI_LIVE_TEST'] == '1' ? false : 'set CHABI_LIVE_TEST=1 to run',
  );
}
