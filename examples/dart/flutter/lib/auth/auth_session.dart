import 'chabi_api.dart';
import 'models.dart';

/// Storage for the refresh token. Access tokens stay in memory.
abstract interface class RefreshTokenStore {
  Future<String?> load();
  Future<void> save(String token);
  Future<void> clear();
}

/// Owns the tokens. Chabi's refresh tokens work once, and using one twice
/// revokes the whole session, so there must be exactly one [AuthSession] in
/// the app. Everything that changes the tokens waits its turn.
class AuthSession {
  AuthSession(this._api, this._store);

  final AuthApi _api;
  final RefreshTokenStore _store;
  Tokens? _tokens;
  Future<void> _last = Future.value();

  Future<void> register(String name, String email, String password) =>
      _api.register(name, email, password);

  Future<void> signIn(String email, String password) =>
      _exclusive(() async => _keep(await _api.signIn(email, password)));

  /// Whether there is a session to resume after the app was restarted.
  Future<bool> hasSession() =>
      _exclusive(() async => _tokens != null || await _store.load() != null);

  Future<Profile> profile() async {
    final token = await _exclusive(_accessToken);
    try {
      return await _api.profile(token);
    } on ChabiException catch (e) {
      if (e.status != 401) rethrow;
      // Refused before its expiry, for example after a key change. Try once more.
      return _api.profile(await _exclusive(() => _accessToken(rejected: token)));
    }
  }

  /// Signs out on this device even when Chabi cannot be reached. In that case
  /// the exception is thrown after the local tokens are gone.
  Future<void> signOut() => _exclusive(() async {
        // A running refresh has finished by now: its new token is the one to revoke.
        final refreshToken = _tokens?.refreshToken ?? await _store.load();
        _tokens = null;
        await _store.clear();
        if (refreshToken != null) await _api.signOut(refreshToken);
      });

  /// Runs [action] after every earlier one has finished or failed.
  Future<T> _exclusive<T>(Future<T> Function() action) {
    final result = _last.then((_) => action());
    _last = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  /// A valid access token, refreshed if it expires within 30 seconds or was
  /// just [rejected].
  Future<String> _accessToken({String? rejected}) async {
    final held = _tokens;
    if (held != null &&
        held.accessToken != rejected &&
        held.expiresAt.difference(DateTime.now()) > const Duration(seconds: 30)) {
      return held.accessToken;
    }
    final current = held?.refreshToken ?? await _store.load();
    if (current == null) throw SignedOutException();
    final Tokens fresh;
    try {
      fresh = await _api.refresh(current);
    } on ChabiException catch (e) {
      // Any other error (such as no network) keeps the session.
      if (e.code != 'invalid_grant') rethrow;
      // Expired, revoked or already used: the user has to sign in again.
      _tokens = null;
      await _store.clear();
      throw SignedOutException();
    }
    await _keep(fresh);
    return fresh.accessToken;
  }

  Future<void> _keep(Tokens fresh) async {
    // Memory first: if storage fails, this run still has the new token.
    _tokens = fresh;
    try {
      await _store.save(fresh.refreshToken);
    } catch (_) {
      // Never leave a used token behind; replaying it would look like theft.
      try {
        await _store.clear();
      } catch (_) {
        // The first failure is the one worth reporting.
      }
      rethrow;
    }
  }
}
