import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import 'auth/auth_session.dart';
import 'auth/models.dart';

enum Screen { loading, signedOut, signedIn }

class AuthController extends ChangeNotifier {
  AuthController(this._session);

  final AuthSession _session;
  Screen screen = Screen.loading;
  Profile? profile;
  String? message;
  bool busy = false;

  Future<void> start() => _perform(() async {
        screen = Screen.signedOut;
        if (await _session.hasSession()) {
          screen = Screen.signedIn;
          profile = await _session.profile();
        }
      });

  Future<void> signIn(String email, String password) =>
      _perform(() => _finishSignIn(email, password));

  Future<void> register(String name, String email, String password) =>
      _perform(() async {
        await _session.register(name, email, password);
        await _finishSignIn(email, password);
      });

  Future<void> loadProfile() =>
      _perform(() async => profile = await _session.profile());

  Future<void> signOut() => _perform(() async {
        try {
          await _session.signOut();
        } finally {
          profile = null;
          screen = Screen.signedOut;
        }
      });

  void clearMessage() {
    message = null;
    notifyListeners();
  }

  Future<void> _finishSignIn(String email, String password) async {
    await _session.signIn(email, password);
    screen = Screen.signedIn;
    profile = await _session.profile();
  }

  Future<void> _perform(Future<void> Function() action) async {
    if (busy) return;
    busy = true;
    message = null;
    notifyListeners();
    try {
      await action();
    } on Exception catch (e) {
      if (e is SignedOutException) {
        profile = null;
        screen = Screen.signedOut;
      }
      message = _describe(e);
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  /// Messages depend on stable error codes; server text is never shown.
  String _describe(Exception e) => switch (e) {
        ChabiException(:final code) => switch (code) {
            'invalid_credentials' => 'Wrong email or password.',
            'email_taken' => 'An account with this email already exists.',
            'validation_failed' =>
              'Check the email address, and choose a longer, less common password.',
            'account_locked' => 'Too many attempts. Try again later.',
            'account_disabled' => 'This account is disabled.',
            'email_not_verified' => 'Verify your email address, then sign in.',
            'rate_limited' => 'Too many requests. Wait a moment and try again.',
            _ => 'Chabi refused the request ($code).',
          },
        SignedOutException() => 'Your session has ended. Sign in again.',
        InvalidResponseException() =>
          'The sign-in response did not match. Check CHABI_ISSUER.',
        PlatformException() => 'Could not use secure storage on this device.',
        http.ClientException() ||
        TimeoutException() =>
          'Could not reach Chabi. Check your connection.',
        _ => 'Something went wrong. Try again.',
      };
}
