import 'package:flutter/foundation.dart';
import 'backend_api.dart';

class AuthStore extends ChangeNotifier {
  AuthStore._() {
    _api.onUnauthorized = () {
      user = null;
      notifyListeners();
    };
  }

  static final AuthStore instance = AuthStore._();
  final BackendApi _api = BackendApi.instance;
  Map<String, dynamic>? user;

  bool get isAuthenticated => _api.isAuthenticated;
  bool get isSuperAdmin => user?['role'] == 'admin';
  bool get isAdmin => isSuperAdmin;
  bool get canManageEducation =>
      isSuperAdmin || user?['role'] == 'education_admin';
  bool get canReviewCommunityReports =>
      isSuperAdmin || user?['role'] == 'report_reviewer';

  Future<void> login(String email, String password) async {
    user = await _api.login(email, password);
    notifyListeners();
  }

  Future<void> register(
    String email,
    String phoneNumber,
    String password,
  ) async {
    await _api.register(email, phoneNumber, password);
  }

  Future<void> verifyEmail(String email, String code) async {
    user = await _api.verifyEmail(email, code);
    notifyListeners();
  }

  Future<void> resendEmailVerification(String email) =>
      _api.resendEmailVerification(email);

  void logout() {
    _api.logout();
    user = null;
    notifyListeners();
  }
}
