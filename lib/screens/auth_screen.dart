import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../l10n.dart';
import '../services/auth_store.dart';
import '../services/backend_api.dart';
import 'forgot_password_screen.dart';
import 'offline_safety_screen.dart';

class AuthScreen extends StatefulWidget {
  final VoidCallback onToggleTheme;
  final ThemeMode themeMode;

  const AuthScreen({
    super.key,
    required this.onToggleTheme,
    required this.themeMode,
  });

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> {
  final _email = TextEditingController();
  final _phone = TextEditingController();
  final _password = TextEditingController();
  final _verificationCode = TextEditingController();
  bool _registering = false;
  bool _awaitingEmailVerification = false;
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _email.dispose();
    _phone.dispose();
    _password.dispose();
    _verificationCode.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final email = _email.text.trim();
    if (_awaitingEmailVerification) {
      final code = _verificationCode.text.trim();
      if (code.length != 8) {
        setState(() => _error = L.t('verification_code_invalid_format'));
        return;
      }
      setState(() {
        _busy = true;
        _error = null;
      });
      try {
        await AuthStore.instance.verifyEmail(email, code);
      } on ApiException catch (error) {
        if (mounted) setState(() => _error = error.message);
      } catch (_) {
        if (mounted) setState(() => _error = L.t('cannot_reach_server'));
      } finally {
        if (mounted) setState(() => _busy = false);
      }
      return;
    }

    if (email.isEmpty ||
        _password.text.isEmpty ||
        (_registering && _phone.text.trim().isEmpty)) {
      setState(() => _error = L.t('please_fill_all_fields'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (_registering) {
        await AuthStore.instance
            .register(email, _phone.text.trim(), _password.text);
        if (!mounted) return;
        setState(() {
          _awaitingEmailVerification = true;
          _verificationCode.clear();
        });
      } else {
        await AuthStore.instance.login(email, _password.text);
      }
    } on ApiException catch (error) {
      setState(() => _error = error.message);
    } catch (_) {
      setState(() => _error = L.t('cannot_reach_server'));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _resendVerificationCode() async {
    final email = _email.text.trim();
    if (email.isEmpty) {
      setState(() => _error = L.t('please_fill_all_fields'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await AuthStore.instance.resendEmailVerification(email);
      if (!mounted) return;
      setState(() {
        _registering = true;
        _awaitingEmailVerification = true;
        _verificationCode.clear();
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(L.t('verification_code_sent'))),
      );
    } on ApiException catch (error) {
      if (mounted) setState(() => _error = error.message);
    } catch (_) {
      if (mounted) setState(() => _error = L.t('cannot_reach_server'));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _openPasswordReset() async {
    final reset = await Navigator.of(context).push<bool>(
      MaterialPageRoute(
        builder: (_) => ForgotPasswordScreen(initialEmail: _email.text.trim()),
      ),
    );
    if (reset == true && mounted) {
      setState(() => _error = null);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(L.t('password_reset_success'))),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(
        actions: [
          IconButton(
            tooltip: L.t(
              L.lang == 'en' ? 'switch_to_amharic' : 'switch_to_english',
            ),
            onPressed: () => setState(
              () => L.lang = L.lang == 'en' ? 'am' : 'en',
            ),
            icon: const Icon(Icons.language),
          ),
          IconButton(
            tooltip: L.t(widget.themeMode == ThemeMode.light
                ? 'switch_to_dark_mode'
                : 'switch_to_light_mode'),
            onPressed: widget.onToggleTheme,
            icon: Icon(widget.themeMode == ThemeMode.light
                ? Icons.dark_mode_outlined
                : Icons.light_mode_outlined),
          ),
        ],
      ),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 400),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Column(
                  children: [
                    SizedBox(
                      width: 76,
                      height: 76,
                      child: Stack(
                        alignment: Alignment.center,
                        children: [
                          Icon(
                            Icons.shield_rounded,
                            size: 72,
                            color: theme.colorScheme.primary,
                          ),
                          Icon(
                            Icons.check_rounded,
                            size: 36,
                            color: theme.colorScheme.onPrimary,
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      'FraudGuard ET',
                      style: theme.textTheme.titleLarge?.copyWith(
                        fontWeight: FontWeight.bold,
                        color: theme.colorScheme.primary,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 24),
                Text(
                  _awaitingEmailVerification
                      ? L.t('verify_your_email')
                      : _registering
                          ? L.t('create_account')
                          : L.t('welcome_back'),
                  style: theme.textTheme.headlineMedium
                      ?.copyWith(fontWeight: FontWeight.bold),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 32),
                if (_awaitingEmailVerification) ...[
                  Text(
                    L
                        .t('verification_code_sent_to')
                        .replaceAll('{email}', _email.text.trim()),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 16),
                  TextField(
                    controller: _verificationCode,
                    enabled: !_busy,
                    keyboardType: TextInputType.number,
                    autofillHints: const [AutofillHints.oneTimeCode],
                    inputFormatters: [
                      FilteringTextInputFormatter.digitsOnly,
                      LengthLimitingTextInputFormatter(8),
                    ],
                    decoration: InputDecoration(
                      labelText: L.t('email_verification_code'),
                      prefixIcon: const Icon(Icons.pin_outlined),
                    ),
                  ),
                  TextButton(
                    onPressed: _busy ? null : _resendVerificationCode,
                    child: Text(L.t('resend_verification_code')),
                  ),
                ] else ...[
                  TextField(
                    controller: _email,
                    enabled: !_busy,
                    keyboardType: TextInputType.emailAddress,
                    autofillHints: const [AutofillHints.email],
                    decoration: InputDecoration(
                      labelText: L.t('email_address'),
                      prefixIcon: const Icon(Icons.email_outlined),
                    ),
                  ),
                  if (_registering) ...[
                    const SizedBox(height: 16),
                    TextField(
                      controller: _phone,
                      enabled: !_busy,
                      keyboardType: TextInputType.phone,
                      autofillHints: const [AutofillHints.telephoneNumber],
                      decoration: InputDecoration(
                        labelText: L.t('phone_number'),
                        hintText: '+251 9...',
                        prefixIcon: const Icon(Icons.phone_outlined),
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      L.t('phone_email_verification_note'),
                      style: theme.textTheme.bodySmall,
                    ),
                  ],
                  const SizedBox(height: 16),
                  TextField(
                    controller: _password,
                    enabled: !_busy,
                    obscureText: true,
                    autofillHints: [
                      _registering
                          ? AutofillHints.newPassword
                          : AutofillHints.password,
                    ],
                    decoration: InputDecoration(
                      labelText: L.t('password'),
                      prefixIcon: const Icon(Icons.lock_outline),
                    ),
                  ),
                ],
                if (_error != null) ...[
                  const SizedBox(height: 16),
                  Text(_error!,
                      style: TextStyle(color: theme.colorScheme.error),
                      textAlign: TextAlign.center),
                ],
                const SizedBox(height: 24),
                FilledButton(
                  onPressed: _busy ? null : _submit,
                  child: _busy
                      ? const SizedBox(
                          width: 20,
                          height: 20,
                          child: CircularProgressIndicator(strokeWidth: 2))
                      : Text(
                          _awaitingEmailVerification
                              ? L.t('verify_email')
                              : _registering
                                  ? L.t('create_account')
                                  : L.t('sign_in'),
                        ),
                ),
                TextButton(
                  onPressed: () => setState(() {
                    if (_awaitingEmailVerification) {
                      _awaitingEmailVerification = false;
                      _verificationCode.clear();
                    } else {
                      _registering = !_registering;
                    }
                    _error = null;
                  }),
                  child: Text(
                    _awaitingEmailVerification
                        ? L.t('use_another_email')
                        : _registering
                            ? L.t('already_have_account')
                            : L.t('new_to_fraudguard'),
                  ),
                ),
                if (!_registering && !_awaitingEmailVerification) ...[
                  TextButton(
                    onPressed: _busy ? null : _openPasswordReset,
                    child: Text(L.t('forgot_password')),
                  ),
                  TextButton(
                    onPressed: _busy ? null : _resendVerificationCode,
                    child: Text(L.t('resend_verification_code')),
                  ),
                ],
                OutlinedButton.icon(
                  onPressed: () => Navigator.of(context).push(
                    MaterialPageRoute(
                      builder: (_) => const OfflineSafetyScreen(),
                    ),
                  ),
                  icon: const Icon(Icons.offline_bolt_outlined),
                  label: Text(L.t('offline_safety_mode')),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
