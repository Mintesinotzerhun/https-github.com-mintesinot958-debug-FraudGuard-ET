import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../l10n.dart';
import '../services/auth_store.dart';
import '../services/backend_api.dart';

class PrivacySettingsScreen extends StatefulWidget {
  const PrivacySettingsScreen({super.key});

  @override
  State<PrivacySettingsScreen> createState() => _PrivacySettingsScreenState();
}

class _PrivacySettingsScreenState extends State<PrivacySettingsScreen> {
  late Future<Map<String, dynamic>> _settings;
  late Future<List<Map<String, dynamic>>> _requests;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _settings = BackendApi.instance.privacySettings();
    _requests = BackendApi.instance.myDataRequests();
  }

  Future<void> _saveTrainingConsent(bool value) async {
    setState(() => _busy = true);
    try {
      final settings = await BackendApi.instance.updatePrivacySettings(
        fraudModelTrainingConsent: value,
      );
      if (mounted) {
        setState(() => _settings = Future.value(settings));
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(L.t('consent_saved'))),
        );
      }
    } on ApiException catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(error.message)),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportData() async {
    setState(() => _busy = true);
    try {
      final data = await BackendApi.instance.exportPersonalData();
      if (!mounted) return;
      final formatted = const JsonEncoder.withIndent('  ').convert(data);
      final account = data['account'] is Map<String, dynamic>
          ? data['account'] as Map<String, dynamic>
          : const <String, dynamic>{};
      final privacySettings = data['privacy_settings'] is Map<String, dynamic>
          ? data['privacy_settings'] as Map<String, dynamic>
          : const <String, dynamic>{};
      const categories = <(String, String)>[
        ('transactions', 'export_transactions'),
        ('community_reports', 'export_community_reports'),
        ('feedback', 'export_feedback'),
        ('escalations', 'export_escalations'),
        ('evidence', 'export_evidence'),
        ('sessions', 'export_sessions'),
        ('notifications', 'export_notifications'),
        ('provider_verification_history', 'export_provider_checks'),
        ('expected_payments', 'export_expected_payments'),
        ('data_requests', 'export_data_requests'),
      ];
      await showDialog<void>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: Text(L.t('export_data_title')),
          content: SizedBox(
            width: 600,
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(L.t('export_summary_description')),
                  const SizedBox(height: 8),
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.person_outline),
                    title: Text(L.t('export_account')),
                    subtitle: Text(
                      '${account['email'] ?? ''} • ${account['role'] ?? ''}',
                    ),
                  ),
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.privacy_tip_outlined),
                    title: Text(L.t('model_training_consent')),
                    subtitle: Text(
                      privacySettings['fraud_model_training_consent'] == true
                          ? L.t('enabled')
                          : L.t('disabled'),
                    ),
                  ),
                  const Divider(),
                  for (final (field, label) in categories)
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: Text(L.t(label)),
                      trailing: Text(
                        '${data[field] is List ? (data[field] as List).length : 0}',
                      ),
                    ),
                  const SizedBox(height: 8),
                  Text(L.t('export_json_hint')),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext),
              child: Text(L.t('cancel')),
            ),
            FilledButton.icon(
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: formatted));
                if (dialogContext.mounted) Navigator.pop(dialogContext);
                if (mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(L.t('data_copied'))),
                  );
                }
              },
              icon: const Icon(Icons.copy),
              label: Text(L.t('copy_json')),
            ),
          ],
        ),
      );
    } on ApiException catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(error.message)),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _requestDeletion() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(L.t('delete_account_title')),
        content: Text(L.t('delete_account_description')),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: Text(L.t('cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: Text(L.t('delete_account')),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    setState(() => _busy = true);
    try {
      await BackendApi.instance.requestAccountDeletion();
      if (mounted) {
        setState(() => _requests = BackendApi.instance.myDataRequests());
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(L.t('deletion_requested'))),
        );
      }
    } on ApiException catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(error.message)),
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _cancelRequest(int id) async {
    try {
      await BackendApi.instance.cancelDataRequest(id);
      if (mounted) {
        setState(() => _requests = BackendApi.instance.myDataRequests());
      }
    } on ApiException catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(error.message)),
        );
      }
    }
  }

  String _statusLabel(String status) => switch (status) {
        'pending' => L.t('request_pending'),
        'in_review' => L.t('request_in_review'),
        'completed' => L.t('request_completed'),
        'rejected' => L.t('request_rejected'),
        'cancelled' => L.t('request_cancelled'),
        _ => status,
      };

  @override
  Widget build(BuildContext context) {
    final isAdmin = AuthStore.instance.isAdmin;
    return Scaffold(
      appBar: AppBar(title: Text(L.t('privacy_title'))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(L.t('privacy_subtitle')),
          const SizedBox(height: 12),
          FutureBuilder<Map<String, dynamic>>(
            future: _settings,
            builder: (context, snapshot) {
              if (snapshot.hasError) {
                return Card(
                  child: ListTile(
                    title: Text(L.t('admin_load_fail')),
                    trailing: IconButton(
                      tooltip: L.t('retry'),
                      onPressed: () => setState(() =>
                          _settings = BackendApi.instance.privacySettings()),
                      icon: const Icon(Icons.refresh),
                    ),
                  ),
                );
              }
              if (!snapshot.hasData) {
                return const Card(
                  child: Padding(
                    padding: EdgeInsets.all(16),
                    child: LinearProgressIndicator(),
                  ),
                );
              }
              return Card(
                child: SwitchListTile(
                  value: snapshot.data!['fraud_model_training_consent'] == true,
                  onChanged: _busy ? null : _saveTrainingConsent,
                  title: Text(L.t('model_training_consent')),
                  subtitle: Text(L.t('model_training_description')),
                ),
              );
            },
          ),
          Card(
            child: ListTile(
              leading: const Icon(Icons.download_outlined),
              title: Text(L.t('export_my_data')),
              trailing: _busy
                  ? const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.chevron_right),
              onTap: _busy ? null : _exportData,
            ),
          ),
          if (!isAdmin)
            Card(
              child: ListTile(
                leading: const Icon(Icons.delete_outline),
                title: Text(L.t('delete_account')),
                trailing: const Icon(Icons.chevron_right),
                onTap: _busy ? null : _requestDeletion,
              ),
            ),
          if (!isAdmin)
            FutureBuilder<List<Map<String, dynamic>>>(
              future: _requests,
              builder: (context, snapshot) {
                if (snapshot.hasError) {
                  return Card(
                    child: ListTile(
                      title: Text(L.t('admin_load_fail')),
                      trailing: IconButton(
                        tooltip: L.t('retry'),
                        onPressed: () => setState(() =>
                            _requests = BackendApi.instance.myDataRequests()),
                        icon: const Icon(Icons.refresh),
                      ),
                    ),
                  );
                }
                if (!snapshot.hasData || snapshot.data!.isEmpty) {
                  return const SizedBox.shrink();
                }
                return Card(
                  child: ExpansionTile(
                    title: Text(L.t('data_request_status')),
                    children: [
                      for (final request in snapshot.data!)
                        ListTile(
                          title:
                              Text(_statusLabel(request['status'].toString())),
                          subtitle: Text(
                            request['review_note']?.toString() ??
                                request['reason']?.toString() ??
                                '',
                          ),
                          trailing: request['status'] == 'pending'
                              ? IconButton(
                                  tooltip: L.t('cancel_deletion_request'),
                                  onPressed: () => _cancelRequest(
                                    (request['id'] as num).toInt(),
                                  ),
                                  icon: const Icon(Icons.close),
                                )
                              : null,
                        ),
                    ],
                  ),
                );
              },
            ),
        ],
      ),
    );
  }
}
