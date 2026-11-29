import 'package:material_ui/material_ui.dart';

import 'auth/auth_session.dart';
import 'auth/chabi_api.dart';
import 'auth/models.dart';
import 'auth/secure_token_store.dart';
import 'auth_controller.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    // Set with --dart-define-from-file=config.json (see config.example.json).
    final config = Configuration(
      url: const String.fromEnvironment('CHABI_URL'),
      issuer: const String.fromEnvironment('CHABI_ISSUER'),
      clientId: const String.fromEnvironment('CHABI_CLIENT_ID'),
      redirectUri: const String.fromEnvironment('CHABI_REDIRECT_URI'),
    );
    // The app's only AuthSession; a second one could replay a refresh token.
    final session = AuthSession(ChabiApi(config), SecureTokenStore());
    runApp(ChabiDemo(controller: AuthController(session)..start()));
  } on ConfigurationException catch (e) {
    runApp(ChabiDemo(problem: e.message));
  }
}

class ChabiDemo extends StatelessWidget {
  const ChabiDemo({super.key, this.controller, this.problem});

  final AuthController? controller;
  final String? problem;

  @override
  Widget build(BuildContext context) {
    final controller = this.controller;
    return MaterialApp(
      title: 'Chabi demo',
      home: Scaffold(
        appBar: AppBar(title: const Text('Chabi demo')),
        body: SafeArea(
          child: controller == null
              ? Padding(
                  padding: const EdgeInsets.all(24),
                  child: Text('Not configured: ${problem ?? 'see README.md'}'),
                )
              : ListenableBuilder(
                  listenable: controller,
                  builder: (context, _) => ListView(
                    padding: const EdgeInsets.all(24),
                    children: [
                      switch (controller.screen) {
                        Screen.loading =>
                          const Center(child: CircularProgressIndicator()),
                        Screen.signedOut => SignInForm(controller: controller),
                        Screen.signedIn => ProfileDetails(controller: controller),
                      },
                      if (controller.message case final message?)
                        Padding(
                          padding: const EdgeInsets.only(top: 16),
                          child: Text(
                            message,
                            style: TextStyle(color: Theme.of(context).colorScheme.error),
                          ),
                        ),
                    ],
                  ),
                ),
        ),
      ),
    );
  }
}

class SignInForm extends StatefulWidget {
  const SignInForm({super.key, required this.controller});

  final AuthController controller;

  @override
  State<SignInForm> createState() => _SignInFormState();
}

class _SignInFormState extends State<SignInForm> {
  final _name = TextEditingController();
  final _email = TextEditingController();
  final _password = TextEditingController();
  bool _creating = false;

  @override
  void dispose() {
    _name.dispose();
    _email.dispose();
    _password.dispose();
    super.dispose();
  }

  void _submit() {
    final email = _email.text.trim();
    final password = _password.text;
    if (email.isEmpty || password.isEmpty) return;
    _password.clear(); // do not keep it in the form longer than needed
    if (_creating) {
      widget.controller.register(_name.text.trim(), email, password);
    } else {
      widget.controller.signIn(email, password);
    }
  }

  @override
  Widget build(BuildContext context) {
    final busy = widget.controller.busy;
    final action = _creating ? 'Create account' : 'Sign in';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        if (_creating)
          TextField(
            controller: _name,
            decoration: const InputDecoration(labelText: 'Name (optional)'),
          ),
        TextField(
          controller: _email,
          keyboardType: TextInputType.emailAddress,
          autocorrect: false,
          decoration: const InputDecoration(labelText: 'Email'),
        ),
        TextField(
          controller: _password,
          obscureText: true,
          enableSuggestions: false,
          autocorrect: false,
          decoration: const InputDecoration(labelText: 'Password'),
        ),
        FilledButton(onPressed: busy ? null : _submit, child: Text(action)),
        TextButton(
          onPressed: busy
              ? null
              : () {
                  setState(() => _creating = !_creating);
                  _password.clear();
                  widget.controller.clearMessage();
                },
          child: Text(_creating ? 'I already have an account' : 'Create an account'),
        ),
      ],
    );
  }
}

class ProfileDetails extends StatelessWidget {
  const ProfileDetails({super.key, required this.controller});

  final AuthController controller;

  @override
  Widget build(BuildContext context) {
    final profile = controller.profile;
    String list(List<String> values) => values.isEmpty ? 'none' : values.join(', ');
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        if (profile != null) ...[
          Text('Email: ${profile.email}'),
          if (profile.name?.isNotEmpty ?? false) Text('Name: ${profile.name}'),
          Text('Roles: ${list(profile.roles)}'),
          Text('Permissions: ${list(profile.permissions)}'),
        ] else if (controller.busy)
          const Center(child: CircularProgressIndicator()),
        FilledButton(
          onPressed: controller.busy ? null : controller.loadProfile,
          child: const Text('Reload'),
        ),
        TextButton(
          onPressed: controller.busy ? null : controller.signOut,
          child: const Text('Sign out'),
        ),
      ],
    );
  }
}
