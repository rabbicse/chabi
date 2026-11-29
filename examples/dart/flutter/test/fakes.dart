import 'package:chabi_demo/auth/auth_session.dart';
import 'package:chabi_demo/auth/chabi_api.dart';
import 'package:chabi_demo/auth/models.dart';

class MemoryStore implements RefreshTokenStore {
  MemoryStore([this.token]);
  String? token;

  @override
  Future<String?> load() async => token;
  @override
  Future<void> save(String token) async => this.token = token;
  @override
  Future<void> clear() async => token = null;
}

class FakeApi implements AuthApi {
  FakeApi({this.refreshError, this.signInError, this.signOutError, this.rejected = const {}});

  final Exception? refreshError;
  final Exception? signInError;
  final Exception? signOutError;
  final Set<String> rejected;
  final refreshes = <String>[];
  final signedOut = <String>[];

  Tokens _tokens(int n) => Tokens(
        accessToken: 'access-$n',
        refreshToken: 'refresh-$n',
        expiresAt: DateTime.now().add(const Duration(minutes: 15)),
      );

  @override
  Future<void> register(String name, String email, String password) async {}

  @override
  Future<Tokens> signIn(String email, String password) async {
    if (signInError case final error?) throw error;
    return _tokens(0);
  }

  @override
  Future<Tokens> refresh(String refreshToken) async {
    refreshes.add(refreshToken);
    final n = refreshes.length;
    await Future<void>.delayed(const Duration(milliseconds: 20));
    if (refreshError case final error?) throw error;
    return _tokens(n);
  }

  @override
  Future<Profile> profile(String accessToken) async {
    if (rejected.contains(accessToken)) throw const ChabiException(401, 'invalid_token');
    return Profile(id: accessToken, email: 'ada@example.com');
  }

  @override
  Future<void> signOut(String refreshToken) async {
    signedOut.add(refreshToken);
    if (signOutError case final error?) throw error;
  }
}
