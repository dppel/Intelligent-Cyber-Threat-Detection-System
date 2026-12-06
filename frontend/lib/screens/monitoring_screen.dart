import 'dart:async';
import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import '../services/monitoring_service.dart';

class MonitoringScreen extends StatefulWidget {
  const MonitoringScreen({super.key});

  @override
  State<MonitoringScreen> createState() => _MonitoringScreenState();
}

class _MonitoringScreenState extends State<MonitoringScreen> {
  bool _isLoading = true;
  String? _errorMessage;

  Map<String, dynamic> _metrics = {};
  Map<String, dynamic> _performance = {};
  List<dynamic> _models = [];
  List<dynamic> _auditLogs = [];

  Timer? _refreshTimer;

  @override
  void initState() {
    super.initState();
    _fetchDiagnostics();
    // Start automated 10-second polling for active operations
    _refreshTimer = Timer.periodic(const Duration(seconds: 10), (_) => _fetchDiagnostics(isSilent: true));
  }

  @override
  void dispose() {
    _refreshTimer?.cancel();
    super.dispose();
  }

  Future<void> _fetchDiagnostics({bool isSilent = false}) async {
    if (!isSilent) {
      setState(() {
        _isLoading = true;
        _errorMessage = null;
      });
    }

    try {
      final results = await Future.wait([
        MonitoringService.fetchMetrics(),
        MonitoringService.fetchPerformance(),
        MonitoringService.fetchModels(),
        MonitoringService.fetchAuditLogs(limit: 30),
      ]);

      if (mounted) {
        setState(() {
          _metrics = results[0] as Map<String, dynamic>;
          _performance = results[1] as Map<String, dynamic>;
          _models = results[2] as List<dynamic>;
          _auditLogs = results[3] as List<dynamic>;
          _isLoading = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _errorMessage = e.toString();
          _isLoading = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isWideScreen = MediaQuery.of(context).size.width > 1100;

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: RefreshIndicator(
        onRefresh: _fetchDiagnostics,
        color: const Color(0xFF3B82F6),
        backgroundColor: const Color(0xFF0F172A),
        child: _isLoading && _metrics.isEmpty
            ? const Center(
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    CircularProgressIndicator(color: Color(0xFF3B82F6), strokeWidth: 3),
                    SizedBox(height: 16),
                    Text(
                      'LOADING TELEMETRY & METRICS...',
                      style: TextStyle(
                        color: Color(0xFF64748B),
                        fontSize: 11,
                        fontWeight: FontWeight.bold,
                        letterSpacing: 1.2,
                      ),
                    ),
                  ],
                ),
              )
            : _errorMessage != null && _metrics.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24.0),
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          const Icon(Icons.error_outline, color: Colors.redAccent, size: 48),
                          const SizedBox(height: 16),
                          Text(
                            'TELEMETRY ERROR',
                            style: GoogleFonts.orbitron(
                              color: Colors.white,
                              fontSize: 18,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            _errorMessage!,
                            textAlign: TextAlign.center,
                            style: const TextStyle(color: Color(0xFF94A3B8)),
                          ),
                          const SizedBox(height: 24),
                          ElevatedButton.icon(
                            onPressed: _fetchDiagnostics,
                            icon: const Icon(Icons.refresh),
                            label: const Text('RETRY QUERY'),
                            style: ElevatedButton.styleFrom(
                              backgroundColor: const Color(0xFF3B82F6),
                              foregroundColor: Colors.white,
                            ),
                          )
                        ],
                      ),
                    ),
                  )
                : SingleChildScrollView(
                    physics: const AlwaysScrollableScrollPhysics(),
                    padding: const EdgeInsets.all(20),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        _buildHeader(theme),
                        const SizedBox(height: 24),
                        _buildHealthSystemState(),
                        const SizedBox(height: 24),
                        _buildMetricsCardsLayout(),
                        const SizedBox(height: 24),
                        if (isWideScreen)
                          Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Expanded(flex: 3, child: _buildModelRegistry(theme)),
                              const SizedBox(width: 20),
                              Expanded(flex: 2, child: _buildAuditTimeline(theme)),
                            ],
                          )
                        else ...[
                          _buildModelRegistry(theme),
                          const SizedBox(height: 24),
                          _buildAuditTimeline(theme),
                        ],
                      ],
                    ),
                  ),
      ),
    );
  }

  Widget _buildHeader(ThemeData theme) {
    final status = _performance['status'] ?? 'healthy';
    final isHealthy = status.toString().toLowerCase() == 'healthy';

    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'PLATFORM OBSERVABILITY & MLOPS',
              style: theme.textTheme.bodyMedium?.copyWith(
                color: const Color(0xFF3B82F6),
                fontWeight: FontWeight.bold,
                letterSpacing: 1.5,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              'Operational Telemetry',
              style: theme.textTheme.headlineSmall?.copyWith(
                color: Colors.white,
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
        // Live status pill
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
          decoration: BoxDecoration(
            color: (isHealthy ? const Color(0xFF10B981) : const Color(0xFFF59E0B)).withOpacity(0.12),
            borderRadius: BorderRadius.circular(30),
            border: Border.all(
              color: (isHealthy ? const Color(0xFF10B981) : const Color(0xFFF59E0B)).withOpacity(0.4),
              width: 1,
            ),
          ),
          child: Row(
            children: [
              Container(
                width: 8,
                height: 8,
                decoration: BoxDecoration(
                  color: isHealthy ? const Color(0xFF10B981) : const Color(0xFFF59E0B),
                  shape: BoxShape.circle,
                  boxShadow: [
                    BoxShadow(
                      color: isHealthy ? const Color(0xFF10B981) : const Color(0xFFF59E0B),
                      blurRadius: 6,
                      spreadRadius: 2,
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Text(
                isHealthy ? 'PROBES: OPERATIONAL' : 'PROBES: WARNING',
                style: TextStyle(
                  color: isHealthy ? const Color(0xFF10B981) : const Color(0xFFF59E0B),
                  fontSize: 10,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 0.5,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildHealthSystemState() {
    final diag = _performance['diagnostics'] ?? {};
    final comp = diag['components'] ?? {};

    final dbHealth = comp['database']?['status'] ?? 'healthy';
    final fsHealth = comp['storage']?['status'] ?? 'healthy';
    final modelsHealth = comp['ml_models']?['status'] ?? 'healthy';

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.health_and_safety_outlined, color: Color(0xFF3B82F6), size: 18),
              const SizedBox(width: 8),
              Text(
                'DIAGNOSTICS & SYSTEM COMPONENT HEALTH',
                style: GoogleFonts.orbitron(
                  color: const Color(0xFF94A3B8),
                  fontSize: 11,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 0.5,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(child: _buildHealthPill('Database Persistence', dbHealth)),
              const SizedBox(width: 12),
              Expanded(child: _buildHealthPill('Storage Permissions', fsHealth)),
              const SizedBox(width: 12),
              Expanded(child: _buildHealthPill('ML Operational Status', modelsHealth)),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildHealthPill(String title, String status) {
    final isHealthy = status.toString().toLowerCase() == 'healthy';
    final color = isHealthy ? const Color(0xFF10B981) : const Color(0xFFEF4444);

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withOpacity(0.05),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withOpacity(0.2), width: 1),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: const TextStyle(color: Color(0xFF64748B), fontSize: 10, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 4),
          Row(
            children: [
              Icon(
                isHealthy ? Icons.check_circle_outline : Icons.error_outline,
                color: color,
                size: 14,
              ),
              const SizedBox(width: 6),
              Text(
                status.toUpperCase(),
                style: TextStyle(
                  color: color,
                  fontWeight: FontWeight.bold,
                  fontSize: 11,
                  letterSpacing: 0.5,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildMetricsCardsLayout() {
    final ingested = _metrics['total_logs_ingested'] ?? 0;
    final rulesTriggered = _metrics['total_rules_triggered'] ?? 0;
    final apiLat = _performance['api_latencies'] ?? {};
    final mlLat = _performance['inference_latencies'] ?? {};
    
    final apiAvg = apiLat['avg'] ?? 0.0;
    final apiP95 = apiLat['p95'] ?? 0.0;
    final mlAvg = mlLat['avg'] ?? 0.0;
    final mlP95 = mlLat['p95'] ?? 0.0;

    final cache = _metrics['cache_telemetry'] ?? {};
    final cacheHitRatio = (cache['hit_ratio'] ?? 0.0) * 100;

    return GridView.count(
      crossAxisCount: MediaQuery.of(context).size.width > 900 ? 4 : 2,
      crossAxisSpacing: 16,
      mainAxisSpacing: 16,
      shrinkWrap: true,
      childAspectRatio: 1.5,
      physics: const NeverScrollableScrollPhysics(),
      children: [
        _buildTelemetryCard(
          title: 'LOGS INGESTED',
          value: '$ingested',
          icon: Icons.article_outlined,
          color: const Color(0xFF3B82F6),
          subtitle: 'Ingestion flow active',
        ),
        _buildTelemetryCard(
          title: 'RULES RUNNING',
          value: '$rulesTriggered',
          icon: Icons.rule_folder_outlined,
          color: const Color(0xFF8B5CF6),
          subtitle: 'Heuristic engine threat checks',
        ),
        _buildTelemetryCard(
          title: 'API P95 LATENCY',
          value: '${apiP95.toStringAsFixed(1)} ms',
          icon: Icons.speed,
          color: const Color(0xFFEF4444),
          subtitle: 'Avg response time: ${apiAvg.toStringAsFixed(1)} ms',
        ),
        _buildTelemetryCard(
          title: 'ML INFERENCE P95',
          value: '${mlP95.toStringAsFixed(1)} ms',
          icon: Icons.psychology_outlined,
          color: const Color(0xFF10B981),
          subtitle: 'Avg prediction time: ${mlAvg.toStringAsFixed(1)} ms',
        ),
      ],
    );
  }

  Widget _buildTelemetryCard({
    required String title,
    required String value,
    required IconData icon,
    required Color color,
    required String subtitle,
  }) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
        boxShadow: [
          BoxShadow(
            color: color.withOpacity(0.02),
            blurRadius: 10,
            spreadRadius: 2,
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                title,
                style: const TextStyle(
                  color: Color(0xFF64748B),
                  fontSize: 10,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 1.0,
                ),
              ),
              Icon(icon, color: color.withOpacity(0.8), size: 18),
            ],
          ),
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                value,
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 20,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                subtitle,
                style: const TextStyle(
                  color: Color(0xFF475569),
                  fontSize: 10,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildModelRegistry(ThemeData theme) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  const Icon(Icons.settings_suggest_outlined, color: Color(0xFF8B5CF6), size: 18),
                  const SizedBox(width: 8),
                  Text(
                    'MLOPS MODEL REGISTRY',
                    style: GoogleFonts.orbitron(
                      color: Colors.white,
                      fontSize: 12,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: BoxDecoration(
                  color: const Color(0xFF8B5CF6).withOpacity(0.1),
                  borderRadius: BorderRadius.circular(4),
                ),
                child: Text(
                  '${_models.length} Versions',
                  style: const TextStyle(color: Color(0xFF8B5CF6), fontSize: 10, fontWeight: FontWeight.bold),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (_models.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 24.0),
              child: Center(
                child: Text(
                  'No models registered in system.',
                  style: TextStyle(color: Color(0xFF475569)),
                ),
              ),
            )
          else
            Table(
              columnWidths: const {
                0: FlexColumnWidth(2),
                1: FlexColumnWidth(1.2),
                2: FlexColumnWidth(1),
                3: FlexColumnWidth(2),
              },
              children: [
                TableRow(
                  decoration: const BoxDecoration(
                    border: Border(bottom: BorderSide(color: Color(0xFF1E293B), width: 1)),
                  ),
                  children: [
                    _buildTableHeaderCell('Model Name'),
                    _buildTableHeaderCell('Version'),
                    _buildTableHeaderCell('Status'),
                    _buildTableHeaderCell('F1 Accuracy'),
                  ],
                ),
                ..._models.map((model) {
                  final name = model['model_name'] ?? '';
                  final version = model['version'] ?? '';
                  final active = model['active'] ?? false;
                  final metrics = model['metrics'] ?? {};
                  final f1 = metrics['f1_score'] ?? metrics['f1'] ?? 0.0;
                  final acc = metrics['accuracy'] ?? 0.0;

                  return TableRow(
                    decoration: const BoxDecoration(
                      border: Border(bottom: BorderSide(color: Color(0xFF1E293B), width: 0.5)),
                    ),
                    children: [
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 10.0),
                        child: Text(
                          name,
                          style: const TextStyle(color: Colors.white, fontSize: 12, fontWeight: FontWeight.w500),
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 10.0),
                        child: Text(
                          version,
                          style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 12),
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 10.0),
                        child: Row(
                          children: [
                            Container(
                              width: 6,
                              height: 6,
                              decoration: BoxDecoration(
                                shape: BoxShape.circle,
                                color: active ? const Color(0xFF10B981) : const Color(0xFF475569),
                              ),
                            ),
                            const SizedBox(width: 6),
                            Text(
                              active ? 'ACTIVE' : 'STANDBY',
                              style: TextStyle(
                                color: active ? const Color(0xFF10B981) : const Color(0xFF64748B),
                                fontSize: 10,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                          ],
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 10.0),
                        child: Text(
                          'F1: ${(f1 * 100).toStringAsFixed(1)}% | Acc: ${(acc * 100).toStringAsFixed(1)}%',
                          style: const TextStyle(color: Color(0xFF3B82F6), fontSize: 11, fontWeight: FontWeight.w600),
                        ),
                      ),
                    ],
                  );
                }),
              ],
            ),
        ],
      ),
    );
  }

  Widget _buildTableHeaderCell(String text) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8.0),
      child: Text(
        text,
        style: const TextStyle(
          color: Color(0xFF475569),
          fontSize: 10,
          fontWeight: FontWeight.bold,
          letterSpacing: 0.5,
        ),
      ),
    );
  }

  Widget _buildAuditTimeline(ThemeData theme) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.history_toggle_off_outlined, color: Color(0xFF10B981), size: 18),
              const SizedBox(width: 8),
              Text(
                'AUDIT LOG ACTIVITY TRAIL',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (_auditLogs.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 24.0),
              child: Center(
                child: Text(
                  'No operator actions logged.',
                  style: TextStyle(color: Color(0xFF475569)),
                ),
              ),
            )
          else
            ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _auditLogs.length > 5 ? 5 : _auditLogs.length,
              separatorBuilder: (_, __) => const SizedBox(height: 12),
              itemBuilder: (context, index) {
                final log = _auditLogs[index];
                final action = log['action'] ?? '';
                final actor = log['actor'] ?? '';
                final details = log['details'] ?? {};
                final status = log['status'] ?? 'success';

                final isWarning = status.toString().toLowerCase() == 'warning';
                final isFailure = status.toString().toLowerCase() == 'failure';
                final badgeColor = isFailure
                    ? const Color(0xFFEF4444)
                    : (isWarning ? const Color(0xFFF59E0B) : const Color(0xFF10B981));

                return Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: const Color(0xFF131B2E),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: const Color(0xFF1E293B), width: 0.5),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Container(
                        padding: const EdgeInsets.all(6),
                        decoration: BoxDecoration(
                          color: badgeColor.withOpacity(0.1),
                          shape: BoxShape.circle,
                        ),
                        child: Icon(
                          isFailure
                              ? Icons.gpp_bad_outlined
                              : (isWarning ? Icons.warning_amber_rounded : Icons.check),
                          color: badgeColor,
                          size: 14,
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                Text(
                                  action.toString().replaceAll('_', ' ').toUpperCase(),
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontSize: 11,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                                Text(
                                  'by $actor',
                                  style: const TextStyle(
                                    color: Color(0xFF64748B),
                                    fontSize: 10,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 4),
                            Text(
                              details.toString().replaceAll('{', '').replaceAll('}', ''),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                color: Color(0xFF94A3B8),
                                fontSize: 10,
                              ),
                            ),
                          ],
                        ),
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
