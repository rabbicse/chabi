import 'package:chabi_demo/auth/auth_session.dart';
import 'package:chabi_demo/auth/models.dart';
import 'package:chabi_demo/auth_controller.dart';
import 'package:chabi_demo/main.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fakes.dart';

void main() {
  Future<void> open(WidgetTester tester, FakeApi api) async {
    final controller = AuthController(AuthSession(api, MemoryStore()))..start();
    await tester.pumpWidget(ChabiDemo(controller: controller));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextField, 'Email'), 'ada@example.com');
    await tester.enterText(find.widgetWithText(TextField, 'Password'), 'a long passphrase');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await tester.pumpAndSettle();
  }

  testWidgets('signs in, shows the profile and signs out', (tester) async {
    final api = FakeApi();
    await open(tester, api);
    expect(find.text('Email: ada@example.com'), findsOneWidget);
    await tester.tap(find.text('Sign out'));
    await tester.pumpAndSettle();
    expect(api.signedOut, ['refresh-0']);
    expect(find.widgetWithText(FilledButton, 'Sign in'), findsOneWidget);
  });

  testWidgets('a wrong password shows a message and clears the field', (tester) async {
    await open(tester, FakeApi(signInError: const ChabiException(401, 'invalid_credentials')));
    expect(find.text('Wrong email or password.'), findsOneWidget);
    final field = tester.widget<TextField>(find.widgetWithText(TextField, 'Password'));
    expect(field.controller!.text, isEmpty);
  });
}
