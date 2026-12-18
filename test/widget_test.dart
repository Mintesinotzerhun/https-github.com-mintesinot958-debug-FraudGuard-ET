import 'dart:convert';

import 'package:eth_fraud_guard/main.dart';
import 'package:eth_fraud_guard/l10n.dart';
import 'package:eth_fraud_guard/screens/education_screen.dart';
import 'package:eth_fraud_guard/screens/onboarding_screen.dart';
import 'package:eth_fraud_guard/screens/offline_safety_screen.dart';
import 'package:eth_fraud_guard/screens/verify_screen.dart';
import 'package:eth_fraud_guard/services/backend_api.dart';
import 'package:eth_fraud_guard/services/speech_locale.dart';
import 'package:eth_fraud_guard/widgets/risk_flag.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  test('Amharic is the initial app language', () {
    expect(L.lang, 'am');
  });

  test('speech uses Amharic voice for Amharic responses', () {
    expect(speechLocaleForText('ደህንነትዎን ይጠብቁ።'), 'am-ET');
    expect(speechLocaleForText('Stay safe.'), 'en-US');
  });

  test('backend init ignores and removes a previously saved URL', () async {
    SharedPreferences.setMockInitialValues({
      'api_base_url': 'http://10.0.2.2:8000',
    });

    await BackendApi.instance.init();

    final preferences = await SharedPreferences.getInstance();
    expect(
      BackendApi.baseUrl,
      'https://https-github-com-mintesinot958-debug-9way.onrender.com',
    );
    expect(preferences.containsKey('api_base_url'), isFalse);
  });

  test('privacy consent update is sent with PUT', () async {
    final requests = <http.Request>[];
    final client = MockClient((request) async {
      requests.add(request);
      if (request.url.path == '/auth/login') {
        return http.Response(
          jsonEncode({
            'access_token': 'test-token',
            'user': {'id': 1, 'email': 'test@example.com', 'role': 'user'},
          }),
          200,
        );
      }
      return http.Response(
        jsonEncode({'detail': 'End the test session.'}),
        401,
      );
    });

    await http.runWithClient(() async {
      await BackendApi.instance.login('test@example.com', 'password');
      await expectLater(
        BackendApi.instance
            .updatePrivacySettings(fraudModelTrainingConsent: true),
        throwsA(isA<ApiException>()),
      );
    }, () => client);

    expect(requests.map((request) => request.method), ['POST', 'PUT']);
    expect(requests.last.headers['authorization'], 'Bearer test-token');
    expect(
      jsonDecode(requests.last.body),
      {'fraud_model_training_consent': true},
    );
  });

  testWidgets(
      'app opens to sign-in when onboarding is done and no session exists',
      (tester) async {
    SharedPreferences.setMockInitialValues({'onboarding_complete': true});
    await tester.pumpWidget(const App());
    await tester.pumpAndSettle();

    expect(find.text(L.t('welcome_back')), findsOneWidget);
    expect(find.textContaining(L.t('new_to_fraudguard')), findsOneWidget);
    expect(find.text(L.t('offline_safety_mode')), findsOneWidget);
    expect(find.text(L.t('resend_verification_code')), findsNothing);
  });

  testWidgets('onboarding language can change before signup', (tester) async {
    tester.view.physicalSize = const Size(360, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    L.lang = 'am';
    addTearDown(() => L.lang = 'am');

    await tester.pumpWidget(
      MaterialApp(home: OnboardingScreen(onFinished: () {})),
    );
    await tester.pump();

    expect(find.text(L.t('verify_payments_intro')), findsOneWidget);
    await tester.tap(find.byTooltip(L.t('switch_to_english')));
    await tester.pump();

    expect(L.lang, 'en');
    expect(find.text(L.t('verify_payments_intro')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('motorcycle animation appears before onboarding finishes',
      (tester) async {
    tester.view.physicalSize = const Size(360, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    L.lang = 'am';
    addTearDown(() => L.lang = 'am');

    await tester.pumpWidget(
      MaterialApp(home: OnboardingScreen(onFinished: () {})),
    );
    await tester.pump();

    final pageView = tester.widget<PageView>(find.byType(PageView));
    pageView.controller!.jumpToPage(3);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 350));

    expect(find.text(L.t('motorcycle_intro')), findsOneWidget);
    expect(find.byIcon(Icons.motorcycle), findsOneWidget);
    expect(find.text(L.t('get_started')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('sign-in page can change language and theme', (tester) async {
    SharedPreferences.setMockInitialValues({'onboarding_complete': true});
    L.lang = 'am';
    await tester.pumpWidget(const App());
    await tester.pumpAndSettle();

    await tester.tap(find.byTooltip(L.t('switch_to_english')));
    await tester.pumpAndSettle();
    expect(find.text(L.t('welcome_back')), findsOneWidget);
    expect(L.lang, 'en');

    await tester.tap(find.byTooltip(L.t('switch_to_dark_mode')));
    await tester.pumpAndSettle();
    expect(tester.widget<MaterialApp>(find.byType(MaterialApp).last).themeMode,
        ThemeMode.dark);

    L.lang = 'am';
  });

  testWidgets('phone-sized sign-in layout shows the logo and app name cleanly',
      (tester) async {
    tester.view.physicalSize = const Size(360, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    SharedPreferences.setMockInitialValues({'onboarding_complete': true});
    L.lang = 'am';

    await tester.pumpWidget(const App());
    await tester.pumpAndSettle();

    final logo = tester.getRect(find.byIcon(Icons.shield_rounded));
    final appName = tester.getRect(find.text('FraudGuard ET'));
    expect(appName.top, greaterThan(logo.bottom));
    expect(appName.bottom, lessThan(tester.view.physicalSize.height));
    expect(find.textContaining('Connected to'), findsNothing);
    expect(find.textContaining('10.0.2.2'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'offline safety mode provides local message analysis and guidance',
      (tester) async {
    await tester.pumpWidget(
      const MaterialApp(home: OfflineSafetyScreen()),
    );
    await tester.pumpAndSettle();

    expect(find.text(L.t('offline_safety_mode')), findsOneWidget);
    await tester.enterText(
      find.byType(TextField),
      'You won a prize! Send your PIN and click http://example.com',
    );
    await tester.tap(find.text(L.t('analyze_offline')));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.textContaining(L.t('scam')).first,
      250,
      scrollable: find.byType(Scrollable).first,
    );

    expect(find.textContaining(L.t('scam')), findsOneWidget);
    expect(find.textContaining(L.t('reason_contains_link')), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text(L.t('stay_safe')),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(
      find.textContaining('ደረሰኝን ለማረጋገጥ'),
      findsOneWidget,
    );
  });

  testWidgets('receipt mismatch shows both recipient names', (tester) async {
    L.lang = 'en';
    BackendApi.instance.logout();
    addTearDown(() => L.lang = 'am');
    final client = MockClient((request) async {
      if (request.url.path == '/transactions/verify') {
        return http.Response(
          jsonEncode({
            'verification_status': 'unverified',
            'risk_score': 80,
            'risk_level': 'high',
            'reasons': [
              'The issuing bank confirmed this receipt.',
              'Provider recipient does not match the intended recipient.',
              'R22: The provider recipient does not match the intended recipient.',
            ],
            'verification_details': {
              'verification_status': 'not_verified',
              'recipient_verification': {
                'status': 'mismatch',
                'expected_recipient': 'OCR name',
                'actual_recipient': 'Provider name',
              },
            },
          }),
          201,
        );
      }
      return http.Response(jsonEncode([]), 200);
    });

    await http.runWithClient(() async {
      await tester.pumpWidget(
        const MaterialApp(home: Scaffold(body: VerifyScreen())),
      );
      await tester.pumpAndSettle();

      final fields = find.byType(TextField);
      await tester.ensureVisible(fields.first);
      await tester.enterText(fields.first, 'receipt-reference');
      await tester.ensureVisible(fields.last);
      await tester.enterText(fields.last, 'OCR name');
      final checkButton = find.text(L.t('check').toUpperCase());
      await tester.ensureVisible(checkButton);
      await tester.tap(checkButton);
      await tester.pumpAndSettle();

      expect(find.textContaining('Expected recipient name: OCR name'),
          findsOneWidget);
      expect(find.textContaining('Provider returned: Provider name'),
          findsOneWidget);
      expect(
        find.textContaining(L.t('receipt_confirmed_but_recipient_mismatch')),
        findsOneWidget,
      );
    }, () => client);
  });

  testWidgets('provider outage is explained as inconclusive, not fraud',
      (tester) async {
    L.lang = 'en';
    BackendApi.instance.logout();
    addTearDown(() => L.lang = 'am');
    final client = MockClient((request) async {
      if (request.url.path == '/transactions/verify') {
        return http.Response(
          jsonEncode({
            'verification_status': 'unverified',
            'risk_score': 35,
            'risk_level': 'medium',
            'reasons': ['The CBE receipt service is unavailable.'],
            'verification_details': {
              'verification_status': 'connection_error',
            },
          }),
          201,
        );
      }
      return http.Response(jsonEncode([]), 200);
    });

    await http.runWithClient(() async {
      await tester.pumpWidget(
        const MaterialApp(home: Scaffold(body: VerifyScreen())),
      );
      await tester.pumpAndSettle();

      final fields = find.byType(TextField);
      await tester.ensureVisible(fields.first);
      await tester.enterText(fields.first, 'receipt-reference');
      final checkButton = find.text(L.t('check').toUpperCase());
      await tester.ensureVisible(checkButton);
      await tester.tap(checkButton);
      await tester.pumpAndSettle();

      expect(find.textContaining(L.t('verification_unavailable_note')),
          findsOneWidget);
      expect(
        find.textContaining('Suspicious payment activity detected'),
        findsNothing,
      );
      expect(find.textContaining(L.t('risk_score_caveat')), findsOneWidget);
    }, () => client);
  });

  testWidgets('Learn shows published community reports only', (tester) async {
    L.lang = 'en';
    BackendApi.instance.logout();
    addTearDown(() => L.lang = 'am');
    final client = MockClient((request) async {
      if (request.url.path == '/community/reports') {
        return http.Response(
          jsonEncode([
            {
              'id': 1,
              'category': 'phishing',
              'title': 'Published safety report',
              'description': 'A published warning for the community.',
              'indicator': 'example.test',
              'provider': 'Example Bank',
              'status': 'published',
              'created_at': '2026-12-18T10:00:00Z',
            },
            {
              'id': 2,
              'category': 'fake_receipt',
              'title': 'Pending report',
              'description': 'This report is still under review.',
              'indicator': null,
              'provider': null,
              'status': 'pending',
              'created_at': '2026-12-18T10:00:00Z',
            },
          ]),
          200,
        );
      }
      return http.Response(jsonEncode([]), 200);
    });

    await http.runWithClient(() async {
      await tester.pumpWidget(
        const MaterialApp(home: Scaffold(body: EducationScreen())),
      );
      await tester.pumpAndSettle();

      expect(find.text('Published safety report'), findsOneWidget);
      expect(find.text('Pending report'), findsNothing);
      expect(find.text(L.t('published_community_reports')), findsOneWidget);
    }, () => client);
  });

  testWidgets('risk flags use low, medium, and high score thresholds',
      (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Wrap(
          children: [
            RiskFlag(score: 29),
            RiskFlag(score: 30),
            RiskFlag(score: 60),
          ],
        ),
      ),
    );

    // RiskFlag renders its label in upper case.
    expect(find.text(L.t('low')), findsOneWidget);
    expect(find.text(L.t('medium')), findsOneWidget);
    expect(find.text(L.t('high')), findsOneWidget);
  });
}
