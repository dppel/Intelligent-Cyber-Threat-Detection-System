import 'package:flutter/material.dart';
import '../services/intelligence_v3_service.dart';

class GovernanceAuditWidget extends StatefulWidget {
  final String sourceIp;

  const GovernanceAuditWidget({
    super.key,
    required this.sourceIp,
  });

  @override
  State<GovernanceAuditWidget> createState() => _GovernanceAuditWidgetState();
}

class _GovernanceAuditWidgetState extends State<GovernanceAuditWidget> {
  bool _isLoading = true;
  String _errorMessage = '';

  Map<String, dynamic> _metadata = {};
  Map<String, dynamic> _activeModel = {};
  List<dynamic> _auditTrail = [];
  List<dynamic> _notifications = [];

  @override
  void initState() {
    super.initState();
    _loadGovernanceData();
  }

  @override
  void didUpdateWidget(covariant GovernanceAuditWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sourceIp != widget.sourceIp) {
      setState(() => _isLoading = true);
      _loadGovernanceData();
    }
  }

  Future<void> _loadGovernanceData() async {
    try {
      final meta = await IntelligenceV3Service.fetchGovernanceMetadata();
      final model = await IntelligenceV3Service.fetchActiveModelTrace();
      final trail = await IntelligenceV3Service.fetchAuditTrail();
      final notes = await IntelligenceV3Service.fetchGovernanceNotifications();

      if (mounted) {
        setState(() {
          _metadata = meta;
          _activeModel = model;
          _auditTrail = trail;
          _notifications = notes;
          _errorMessage = '';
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
    if (_isLoading) {
      return const SizedBox(
        height: 300,
        child: Center(
          child: CircularProgressIndicator(color: Colors.purpleAccent),
        ),
      );
    }

    if (_errorMessage.isNotEmpty) {
      return Container(
        padding: const EdgeInsets.all(18),
        decoration: BoxDecoration(
          color: const Color(0xFF1E293B),
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: Colors.redAccent.withOpacity(0.3), width: 1.5),
        ),
        child: Column(
          children: [
            const Icon(Icons.error_outline, color: Colors.redAccent, size: 32),
            const SizedBox(height: 8),
            Text(
              'Failed to retrieve analytics governance logs',
              style: TextStyle(color: Colors.grey[200], fontWeight: FontWeight.bold, fontSize: 13),
            ),
            const SizedBox(height: 4),
            Text(_errorMessage, textAlign: TextAlign.center, style: const TextStyle(color: Colors.grey, fontSize: 11)),
          ],
        ),
      );
    }

    final String complianceState = _metadata['governance_framework_state'] ?? 'Active';
    final int auditedLogs = _metadata['total_audited_predictions'] ?? 0;
    final int executions = _metadata['job_executions_registered'] ?? 0;
    final List<dynamic> complianceStandards = _metadata['compliance_standards_met'] ?? ['SOC-2', 'NIST'];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              children: [
                const Icon(Icons.gavel, color: Colors.purpleAccent, size: 22),
                const SizedBox(width: 8),
                const Text(
                  'ALGORITHMIC GOVERNANCE & MODEL AUDITING CONSOLE',
                  style: TextStyle(
                    color: Colors.white,
                    fontWeight: FontWeight.bold,
                    fontSize: 12.5,
                    letterSpacing: 0.8,
                  ),
                ),
              ],
            ),
            IconButton(
              icon: const Icon(Icons.refresh, color: Colors.purpleAccent, size: 18),
              onPressed: () {
                setState(() => _isLoading = true);
                _loadGovernanceData();
              },
            ),
          ],
        ),
        const SizedBox(height: 14),
        
        // 1. Compliance overview card
        Container(
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            color: const Color(0xFF0F172A).withOpacity(0.90),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: Colors.purpleAccent.withOpacity(0.20), width: 1.0),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('GOVERNANCE STATUS', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                      const SizedBox(height: 4),
                      Text(complianceState.toUpperCase(), style: const TextStyle(color: Color(0xFF00F5D4), fontSize: 13, fontWeight: FontWeight.bold)),
                    ],
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: [
                      const Text('TELEMETRY RUNS', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                      const SizedBox(height: 4),
                      Text('$executions jobs', style: const TextStyle(color: Colors.white70, fontSize: 13, fontWeight: FontWeight.bold)),
                    ],
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: [
                      const Text('TOTAL AUDITED SAMPLES', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                      const SizedBox(height: 4),
                      Text('$auditedLogs items', style: const TextStyle(color: Colors.white, fontSize: 13, fontWeight: FontWeight.bold)),
                    ],
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8.0,
                children: complianceStandards.map((std) {
                  return Chip(
                    backgroundColor: Colors.purpleAccent.withOpacity(0.12),
                    side: const BorderSide(color: Colors.purpleAccent, width: 0.8),
                    visualDensity: VisualDensity.compact,
                    labelPadding: const EdgeInsets.symmetric(horizontal: 4, vertical: -2),
                    label: Text(
                      std,
                      style: const TextStyle(color: Colors.white, fontSize: 9, fontWeight: FontWeight.bold),
                    ),
                  );
                }).toList(),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),

        // 2. Active Model Hyperparameter Lineage Card
        Container(
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            color: const Color(0xFF0F172A).withOpacity(0.90),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: const Color(0xFF334155), width: 1.0),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Row(
                    children: const [
                      Icon(Icons.psychology, color: Colors.white70, size: 18),
                      SizedBox(width: 8),
                      Text('ACTIVE CLASSIFIER SPECIFICATIONS', style: TextStyle(color: Colors.white, fontSize: 12, fontWeight: FontWeight.bold)),
                    ],
                  ),
                  Text(
                    _activeModel['active_version'] ?? 'N/A',
                    style: const TextStyle(color: Colors.cyanAccent, fontSize: 10, fontWeight: FontWeight.bold),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              const Divider(color: Color(0xFF1E293B), height: 1),
              const SizedBox(height: 12),
              
              // Hyperparameter list
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text('HYPERPARAMETERS LINEAGE', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                        const SizedBox(height: 6),
                        ...(_activeModel['hyperparameters_lineage'] as Map<String, dynamic>? ?? {}).entries.map((entry) {
                          return Padding(
                            padding: const EdgeInsets.only(bottom: 4),
                            child: Row(
                              children: [
                                Text('${entry.key}: ', style: TextStyle(color: Colors.grey[500], fontSize: 10)),
                                Text('${entry.value}', style: const TextStyle(color: Colors.white70, fontSize: 10, fontWeight: FontWeight.bold)),
                              ],
                            ),
                          );
                        }),
                      ],
                    ),
                  ),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text('PERFORMANCE METRICS', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                        const SizedBox(height: 6),
                        ...(_activeModel['performance_metrics'] as Map<String, dynamic>? ?? {}).entries.map((entry) {
                          return Padding(
                            padding: const EdgeInsets.only(bottom: 4),
                            child: Row(
                              children: [
                                Text('${entry.key.toUpperCase()}: ', style: TextStyle(color: Colors.grey[500], fontSize: 10)),
                                Text(
                                  (entry.value is double) ? (entry.value as double).toStringAsFixed(3) : '${entry.value}',
                                  style: const TextStyle(color: Color(0xFF00F5D4), fontSize: 10, fontWeight: FontWeight.bold),
                                ),
                              ],
                            ),
                          );
                        }),
                      ],
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),

        // 3. Prediction Provenance Audit Logs Table
        const Text(
          'EXPLANATORY AUDIT RECORDS HISTORY',
          style: TextStyle(color: Colors.white70, fontSize: 11, fontWeight: FontWeight.bold, letterSpacing: 0.8),
        ),
        const SizedBox(height: 8),
        if (_auditTrail.isEmpty)
          Container(
            padding: const EdgeInsets.all(16),
            alignment: Alignment.center,
            decoration: BoxDecoration(color: const Color(0xFF0F172A), borderRadius: BorderRadius.circular(8)),
            child: Text('No explainers recorded in auditing registry database.', style: TextStyle(color: Colors.grey[600], fontSize: 11)),
          )
        else
          Container(
            decoration: BoxDecoration(
              color: const Color(0xFF0F172A).withOpacity(0.95),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: const Color(0xFF334155), width: 1.0),
            ),
            child: ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _auditTrail.length > 5 ? 5 : _auditTrail.length,
              separatorBuilder: (context, index) => const Divider(color: Color(0xFF1E293B), height: 1),
              itemBuilder: (context, index) {
                final log = _auditTrail[index];
                final String ip = log['source_ip'] ?? '0.0.0.0';
                final String feat = log['primary_feature_driver'] ?? 'None';
                final double weight = (log['driver_impact_score'] as num?)?.toDouble() ?? 0.0;
                final String status = log['fairness_assessment'] ?? 'Nominal';

                Color stateColor = const Color(0xFF00F5D4);
                if (status.toLowerCase().contains('severe') || status.toLowerCase().contains('critical')) {
                  stateColor = const Color(0xFFFF2A6D);
                } else if (status.toLowerCase().contains('warning')) {
                  stateColor = Colors.orangeAccent;
                }

                return ListTile(
                  dense: true,
                  title: Row(
                    children: [
                      Text(ip, style: const TextStyle(color: Colors.white, fontWeight: FontWeight.bold, fontSize: 11)),
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 2),
                        decoration: BoxDecoration(color: stateColor.withOpacity(0.12), borderRadius: BorderRadius.circular(4)),
                        child: Text(
                          status.toUpperCase(),
                          style: TextStyle(color: stateColor, fontSize: 8, fontWeight: FontWeight.bold),
                        ),
                      ),
                    ],
                  ),
                  subtitle: Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text('Primary driver: ${feat.replaceAll('_', ' ')} (${(weight*100).toStringAsFixed(1)}%)', style: TextStyle(color: Colors.grey[500], fontSize: 10)),
                  ),
                );
              },
            ),
          ),
        const SizedBox(height: 16),

        // 4. Governance Notifications
        if (_notifications.isNotEmpty) ...[
          const Text(
            'ACTIVE GOVERNANCE RETRAINING & DRIFT ALERTS',
            style: TextStyle(color: Colors.white70, fontSize: 11, fontWeight: FontWeight.bold, letterSpacing: 0.8),
          ),
          const SizedBox(height: 8),
          Container(
            decoration: BoxDecoration(
              color: const Color(0xFF0F172A).withOpacity(0.95),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: const Color(0xFFFF2A6D).withOpacity(0.20), width: 1.0),
            ),
            child: ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _notifications.length > 3 ? 3 : _notifications.length,
              separatorBuilder: (context, index) => const Divider(color: Color(0xFF1E293B), height: 1),
              itemBuilder: (context, index) {
                final note = _notifications[index];
                final String alertType = note['alert_type'] ?? 'ALERT';
                final String message = note['message'] ?? '';

                Color alertColor = Colors.orangeAccent;
                if (alertType.contains('CRITICAL') || alertType.contains('RECOMMENDED')) {
                  alertColor = const Color(0xFFFF2A6D);
                }

                return ListTile(
                  dense: true,
                  leading: Icon(Icons.warning_amber_rounded, color: alertColor, size: 18),
                  title: Text(
                    alertType.replaceAll('_', ' '),
                    style: TextStyle(color: alertColor, fontSize: 10, fontWeight: FontWeight.bold),
                  ),
                  subtitle: Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Text(message, style: TextStyle(color: Colors.grey[300], fontSize: 11)),
                  ),
                );
              },
            ),
          ),
        ],
      ],
    );
  }
}
