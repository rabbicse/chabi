import 'package:chabi_demo/auth/auth_session.dart';
import 'package:chabi_demo/auth/chabi_api.dart';
import 'package:chabi_demo/auth/models.dart';
import 'package:chabi_demo/auth/pkce.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

import 'fakes.dart';

void main() {
  group('protocol', () {
    test('challenge matches RFC 7636', () {
      expect(
        Pkce('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk').challenge,
        'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      );
    });

    test('every sign-in gets a new verifier', () {
      expect(Pkce().verifier, hasLength(43));
      expect(Pkce().verifier, isNot(Pkce().verifier));
    });

    test('both error shapes are read', () {
      expect(errorCode('{"error":{"code":"account_locked"}}'), 'account_locked');
      expect(errorCode('{"error":"invalid_grant"}'), 'invalid_grant');
      for (final body in ['<html>', '', '[]', '{}']) {
        expect(errorCode(body), 'unexpected_response');
      }
    });

    test('only https and local servers are accepted', () {
      Configuration config(String url) =>
          Configuration(url: url, issuer: 'x', clientId: 'x', redirectUri: 'x');
      for (final url in [
        'http://id.example.com',
        'http://localhost.example.com',
        'http://127.0.0.1@evil.test',
        'ftp://localhost',
        '',
      ]) {
        expect(() => config(url), throwsA(isA<ConfigurationException>()), reason: url);
      }
      for (final url in [
        'https://id.example.com',
        'http://localhost:8080',
        'http://10.0.2.2:8080',
      ]) {
        config(url);
      }
    });
  });

  group('session', () {
    test('concurrent callers share one refresh', () async {
      final api = FakeApi();
      final store = MemoryStore('stored');
      final session = AuthSession(api, store);
      final profiles = await Future.wait(List.generate(10, (_) => session.profile()));
      expect(profiles.map((p) => p.id).toSet(), {'access-1'});
      expect(api.refreshes, ['stored']);
      expect(store.token, 'refresh-1');
    });

    test('a rejected access token is refreshed once', () async {
      final api = FakeApi(rejected: {'access-0'});
      final session = AuthSession(api, MemoryStore());
      await session.signIn('', '');
      expect((await session.profile()).id, 'access-1');
      expect(api.refreshes, ['refresh-0']);
    });

    test('invalid_grant ends the session', () async {
      final store = MemoryStore('stored');
      final session = AuthSession(
        FakeApi(refreshError: const ChabiException(400, 'invalid_grant')),
        store,
      );
      await expectLater(session.profile(), throwsA(isA<SignedOutException>()));
      expect(store.token, isNull);
    });

    test('a network failure keeps the session', () async {
      final store = MemoryStore('stored');
      final session = AuthSession(
        FakeApi(refreshError: http.ClientException('offline')),
        store,
      );
      await expectLater(session.profile(), throwsA(isA<http.ClientException>()));
      expect(store.token, 'stored');
    });

    test('sign-out clears the device even offline', () async {
      final store = MemoryStore('stored');
      final session = AuthSession(
        FakeApi(signOutError: http.ClientException('offline')),
        store,
      );
      await expectLater(session.signOut(), throwsA(isA<http.ClientException>()));
      expect(store.token, isNull);
      await expectLater(session.profile(), throwsA(isA<SignedOutException>()));
    });

    test('sign-out during a refresh revokes the new token', () async {
      final api = FakeApi();
      final store = MemoryStore('stored');
      final session = AuthSession(api, store);
      final profile = session.profile();
      await Future<void>.delayed(const Duration(milliseconds: 5));
      expect(api.refreshes, ['stored']);
      await session.signOut();
      await profile;
      expect(api.signedOut, ['refresh-1']);
      expect(store.token, isNull);
    });
  });
}
