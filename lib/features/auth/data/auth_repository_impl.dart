import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:riverpod_annotation/riverpod_annotation.dart';
import 'package:sign_in_with_apple/sign_in_with_apple.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../../../core/config/env.dart';
import '../../../core/errors/app_exception.dart';
import '../../../core/logging/app_logger.dart';
import '../domain/entities/app_user.dart';
import '../domain/repositories/auth_repository.dart';

part 'auth_repository_impl.g.dart';

/// Supabase implementation of [AuthRepository].
///
/// This is the only file in the app that knows auth is Supabase. Both sign-ins
/// are native (Google/Apple SDK sheet) and hand an ID token to
/// `supabase.auth.signInWithIdToken`.
class SupabaseAuthRepository implements AuthRepository {
  SupabaseAuthRepository();

  /// Null when SUPABASE_URL / SUPABASE_PUBLISHABLE_KEY are not set.
  SupabaseClient? get _client => Env.hasSupabase ? Supabase.instance.client : null;

  SupabaseClient get _requireClient => _client ?? (throw const NotConfiguredException('Supabase'));

  @override
  AppUser? get currentUser => _toAppUser(_client?.auth.currentUser);

  @override
  Stream<AppUser?> get userChanges {
    final client = _client;
    if (client == null) return const Stream.empty();
    return client.auth.onAuthStateChange.map((state) => _toAppUser(state.session?.user));
  }

  // --- Google -----------------------------------------------------------------

  Future<void>? _googleInit;

  /// google_sign_in v7 must be initialized exactly once.
  Future<void> _initGoogle() => _googleInit ??= GoogleSignIn.instance.initialize(
    // iOS client id. Null falls back to GIDClientID in Info.plist.
    clientId: Platform.isIOS && Env.isSet(Env.googleIosClientId) ? Env.googleIosClientId : null,
    // Web client id: the ID token's audience, which Supabase verifies.
    serverClientId: Env.googleWebClientId,
  );

  /// Follows Supabase's guide for google_sign_in v7: ID token + access token, no nonce.
  /// On iOS, enable "Skip nonce check" for the Google provider in the Supabase dashboard.
  @override
  Future<AppUser?> signInWithGoogle() => _guard(() async {
    final client = _requireClient;
    if (!Env.hasGoogleSignIn) throw const NotConfiguredException('Google Sign-In');
    await _initGoogle();

    final GoogleSignInAccount account;
    try {
      account = await GoogleSignIn.instance.authenticate();
    } on GoogleSignInException catch (e) {
      if (e.code == GoogleSignInExceptionCode.canceled) return null;
      rethrow;
    }

    const scopes = ['email', 'profile'];
    final authorization =
        await account.authorizationClient.authorizationForScopes(scopes) ??
        await account.authorizationClient.authorizeScopes(scopes);

    final idToken = account.authentication.idToken;
    if (idToken == null) throw const SignInFailedException('Google returned no ID token');

    final response = await client.auth.signInWithIdToken(
      provider: OAuthProvider.google,
      idToken: idToken,
      accessToken: authorization.accessToken,
    );
    return _toAppUser(response.user);
  });

  // --- Apple ------------------------------------------------------------------

  @override
  bool get isAppleSignInAvailable => Platform.isIOS;

  @override
  Future<AppUser?> signInWithApple() => _guard(() async {
    final client = _requireClient;
    if (!isAppleSignInAvailable) throw const UnsupportedPlatformException('Apple sign-in is iOS only');

    // Apple gets the SHA-256 of the nonce; Supabase gets the raw nonce and checks they match.
    final rawNonce = _randomNonce();
    final hashedNonce = sha256.convert(utf8.encode(rawNonce)).toString();

    final AuthorizationCredentialAppleID credential;
    try {
      credential = await SignInWithApple.getAppleIDCredential(
        scopes: [AppleIDAuthorizationScopes.email, AppleIDAuthorizationScopes.fullName],
        nonce: hashedNonce,
      );
    } on SignInWithAppleAuthorizationException catch (e) {
      if (e.code == AuthorizationErrorCode.canceled) return null;
      rethrow;
    }

    final idToken = credential.identityToken;
    if (idToken == null) throw const SignInFailedException('Apple returned no identity token');

    final response = await client.auth.signInWithIdToken(
      provider: OAuthProvider.apple,
      idToken: idToken,
      nonce: rawNonce,
    );

    // Apple sends the name only on the very first sign-in, so save it now or it's lost.
    final fullName = [credential.givenName, credential.familyName].whereType<String>().join(' ').trim();
    if (fullName.isNotEmpty) {
      await client.auth.updateUser(UserAttributes(data: {'full_name': fullName}));
      return _toAppUser(client.auth.currentUser);
    }
    return _toAppUser(response.user);
  });

  // --- Sign out ---------------------------------------------------------------

  @override
  Future<void> signOut() => _guard(() async {
    await _client?.auth.signOut();
    // Also sign out of Google, so the account picker shows next time.
    if (_googleInit != null) await GoogleSignIn.instance.signOut();
  });

  // --- Helpers ----------------------------------------------------------------

  /// Turns SDK errors into [AppException]s.
  Future<T> _guard<T>(Future<T> Function() action) async {
    try {
      return await action();
    } on AppException {
      rethrow;
    } on SocketException catch (e) {
      throw NetworkException(e.message);
    } on AuthRetryableFetchException catch (e) {
      throw NetworkException(e.message);
    } on AuthException catch (e, s) {
      AppLogger.e('Supabase auth error', e, s);
      throw SignInFailedException(e.message);
    } catch (e, s) {
      AppLogger.e('Sign-in error', e, s);
      throw SignInFailedException(e.toString());
    }
  }

  static AppUser? _toAppUser(User? user) {
    if (user == null) return null;
    final meta = user.userMetadata ?? const {};
    return AppUser(
      id: user.id,
      email: user.email,
      displayName: (meta['full_name'] ?? meta['name']) as String?,
      photoUrl: (meta['avatar_url'] ?? meta['picture']) as String?,
    );
  }

  static String _randomNonce([int length = 32]) {
    const chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVXYZabcdefghijklmnopqrstuvwxyz-._';
    final random = Random.secure();
    return List.generate(length, (_) => chars[random.nextInt(chars.length)]).join();
  }
}

@Riverpod(keepAlive: true)
AuthRepository authRepository(Ref ref) => SupabaseAuthRepository();
