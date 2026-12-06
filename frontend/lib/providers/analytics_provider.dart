import 'package:flutter/material.dart';
import '../models/analytics_model.dart';
import '../models/anomaly_model.dart';
import '../models/threat_model.dart';
import '../models/report_model.dart';
import '../services/analytics_service.dart';
import '../services/anomaly_service.dart';
import '../services/web_socket_service.dart';

class AnalyticsProvider with ChangeNotifier {
  // Global dashboard UI states
  bool _isLoading = false;
  bool _hasError = false;
  String _errorMessage = '';

  // Specific asynchronous workflow states
  bool _isUploading = false;
  bool _isRetraining = false;
  String? _uploadSuccessMessage;

  // Cached API Data States
  AnalyticsModel _analyticsData = AnalyticsModel.empty();
  List<ThreatModel> _threatsList = [];
  List<AnomalyModel> _anomaliesList = [];
  List<ReportModel> _reportsCatalog = [];
  final Set<String> _quarantinedIps = {};
  
  String? _activeReportText;
  String? _activeReportFilename;

  // WebSocket real-time subscription properties
  WebSocketService? _wsService;
  final List<Map<String, dynamic>> _recentEvents = [];

  // Getters
  Set<String> get quarantinedIps => _quarantinedIps;

  AnalyticsProvider() {
    // Automatically establish live WebSocket listener upon provider instantiation
    initWebSocket();
  }

  // Getters
  List<Map<String, dynamic>> get recentEvents => _recentEvents;

  // Getters
  bool get isLoading => _isLoading;
  bool get hasError => _hasError;
  String get errorMessage => _errorMessage;

  bool get isUploading => _isUploading;
  bool get isRetraining => _isRetraining;
  String? get uploadSuccessMessage => _uploadSuccessMessage;

  AnalyticsModel get analyticsData => _analyticsData;
  List<ThreatModel> get threatsList => _threatsList;
  List<AnomalyModel> get anomaliesList => _anomaliesList;
  List<ReportModel> get reportsCatalog => _reportsCatalog;

  String? get activeReportText => _activeReportText;
  String? get activeReportFilename => _activeReportFilename;

  // Concurrent loader for complete telemetry dashboard sync
  Future<void> loadDashboardData({bool silent = false}) async {
    if (!silent) {
      _isLoading = true;
      _hasError = false;
      _errorMessage = '';
      notifyListeners();
    }

    try {
      // Execute all API requests in parallel using Future.wait for maximum throughput
      final results = await Future.wait([
        AnalyticsService.fetchSummary(),
        AnalyticsService.fetchThreats(),
        AnomalyService.fetchFlaggedAnomalies(),
        AnalyticsService.fetchReportsCatalog(),
        AnalyticsService.fetchActiveQuarantines(),
      ]);

      _analyticsData = results[0] as AnalyticsModel;
      _threatsList = results[1] as List<ThreatModel>;
      _anomaliesList = results[2] as List<AnomalyModel>;
      _reportsCatalog = results[3] as List<ReportModel>;
      
      final activeBlocks = results[4] as List<String>;
      _quarantinedIps.clear();
      _quarantinedIps.addAll(activeBlocks);

      _hasError = false;
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString().replaceAll('Exception:', '').trim();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  // Refetch threats list only (useful for risk-tier filter transitions)
  Future<void> filterThreats(String riskTier) async {
    _isLoading = true;
    notifyListeners();
    try {
      _threatsList = await AnalyticsService.fetchThreats(riskTier: riskTier);
      _hasError = false;
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  // Refits the Scikit-learn estimators on-demand and triggers live database refresh
  Future<void> retrainModels() async {
    _isRetraining = true;
    _hasError = false;
    notifyListeners();

    try {
      await AnomalyService.triggerRetraining();
      // Silently reload dashboard states to draw updated dynamic threat metrics
      await loadDashboardData(silent: true);
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString().replaceAll('Exception:', '').trim();
    } finally {
      _isRetraining = false;
      notifyListeners();
    }
  }

  // Handles raw CSV file bytes ingestion and runs the calculation pipelines
  Future<void> uploadLogFile(String logType, String filename, List<int> fileBytes) async {
    _isUploading = true;
    _uploadSuccessMessage = null;
    _hasError = false;
    notifyListeners();

    try {
      final message = await AnomalyService.uploadSecurityLogFile(
        logType: logType,
        filename: filename,
        fileBytes: fileBytes,
      );
      _uploadSuccessMessage = message;
      // Silently synchronize state databases post-ingestion
      await loadDashboardData(silent: true);
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString().replaceAll('Exception:', '').trim();
    } finally {
      _isUploading = false;
      notifyListeners();
    }
  }

  // Fetches flat TXT file reports summary to draw it inside the UI reader
  Future<void> viewReportContent(String filename) async {
    _isLoading = true;
    _activeReportFilename = filename;
    _activeReportText = null;
    notifyListeners();

    try {
      final text = await AnalyticsService.downloadReportText(filename);
      _activeReportText = text;
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  // Wipes active report reader states
  void closeReportReader() {
    _activeReportText = null;
    _activeReportFilename = null;
    notifyListeners();
  }

  // Clears active success messages
  void clearSuccessMessage() {
    _uploadSuccessMessage = null;
    notifyListeners();
  }

  // Manually quarantines a host IP and silent-reloads the UI state database
  Future<void> quarantineHost(String ip, String reason) async {
    _isLoading = true;
    _hasError = false;
    notifyListeners();
    try {
      await AnalyticsService.quarantineHost(ip, reason);
      _quarantinedIps.add(ip);
      await loadDashboardData(silent: true);
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString().replaceAll('Exception:', '').trim();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  // Manually releases a host IP and silent-reloads the UI state database
  Future<void> releaseHost(String ip) async {
    _isLoading = true;
    _hasError = false;
    notifyListeners();
    try {
      await AnalyticsService.releaseHost(ip);
      _quarantinedIps.remove(ip);
      await loadDashboardData(silent: true);
    } catch (e) {
      _hasError = true;
      _errorMessage = e.toString().replaceAll('Exception:', '').trim();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  /// Establishes WS connection to unified live stream and distributes JSON packets reactively
  void initWebSocket() {
    _wsService?.dispose();
    _wsService = WebSocketService(channelName: 'live');

    _wsService!.stream.listen((payload) {
      final type = payload['type'];
      print('[WebSocket] Received payload type: $type');

      if (type == 'event') {
        _recentEvents.insert(0, payload);
        if (_recentEvents.length > 50) {
          _recentEvents.removeLast();
        }
        notifyListeners();
      } else if (type == 'anomaly') {
        final anomaly = AnomalyModel.fromJson(payload);
        final existingIdx = _anomaliesList.indexWhere(
          (element) => element.sourceIp == anomaly.sourceIp && element.profileType == anomaly.profileType,
        );
        if (existingIdx != -1) {
          _anomaliesList[existingIdx] = anomaly;
        } else {
          _anomaliesList.insert(0, anomaly);
        }
        notifyListeners();
      } else if (type == 'threat') {
        final threat = ThreatModel.fromJson(payload);
        final existingIdx = _threatsList.indexWhere(
          (element) => element.sourceIp == threat.sourceIp,
        );
        if (existingIdx != -1) {
          _threatsList[existingIdx] = threat;
        } else {
          _threatsList.insert(0, threat);
        }
        // Keep list dynamically prioritized by Threat Score descending
        _threatsList.sort((a, b) => b.threatScore.compareTo(a.threatScore));
        notifyListeners();
      } else if (type == 'mitigation_alert') {
        final ip = payload['source_ip'] as String;
        final status = payload['status'] as String;
        if (status == 'Quarantined') {
          _quarantinedIps.add(ip);
        } else if (status == 'Released') {
          _quarantinedIps.remove(ip);
        }
        // Sync states silently
        loadDashboardData(silent: true);
      } else if (type == 'analytics') {
        if (payload['data'] != null) {
          _analyticsData = AnalyticsModel.fromJson(payload['data'] as Map<String, dynamic>);
          notifyListeners();
        }
      }
    });

    _wsService!.connect();
  }

  @override
  void dispose() {
    _wsService?.dispose();
    super.dispose();
  }
}
