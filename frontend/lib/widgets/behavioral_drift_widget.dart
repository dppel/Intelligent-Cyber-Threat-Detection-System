import 'package:flutter/material.dart';
import '../services/intelligence_v3_service.dart';

class BehavioralDriftWidget extends StatefulWidget {
  final String sourceIp;

  const BehavioralDriftWidget({
    super.key,
    required this.sourceIp,
  });

  @override
  State<BehavioralDriftWidget> createState() => _BehavioralDriftWidgetState();
}

class _BehavioralDriftWidgetState extends State<BehavioralDriftWidget> with SingleTickerProviderStateMixin {
  bool _isLoading = true;
  String _errorMessage = '';
  Map<String, dynamic> _driftData = {};
  late AnimationController _animController;

  @override
  void initState() {
    super.initState();
    _animController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1200),
    );
    _loadDriftData();
  }

  @override
  void dispose() {
    _animController.dispose();
    super.dispose();
  }

  @override
  void didUpdateWidget(covariant BehavioralDriftWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sourceIp != widget.sourceIp) {
      setState(() => _isLoading = true);
      _loadDriftData();
    }
  }

  Future<void> _loadDriftData() async {
    try {
      final data = await IntelligenceV3Service.fetchUnifiedHostIntelligence(widget.sourceIp);
      if (mounted) {
        setState(() {
          _driftData = data['behavioral_drift'] ?? {};
          _errorMessage = '';
          _isLoading = false;
        });
        _animController.forward(from: 0.0);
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
        height: 250,
        child: Center(
          child: CircularProgressIndicator(color: Colors.cyanAccent),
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
              'Failed to load behavioral drift telemetry',
              style: TextStyle(color: Colors.grey[200], fontWeight: FontWeight.bold, fontSize: 13),
            ),
            const SizedBox(height: 4),
            Text(_errorMessage, textAlign: TextAlign.center, style: const TextStyle(color: Colors.grey, fontSize: 11)),
          ],
        ),
      );
    }

    final double driftPct = (_driftData['behavioral_drift_percentage'] as num?)?.toDouble() ?? 0.0;
    final bool driftDetected = _driftData['drift_detected'] as bool? ?? false;
    final String status = _driftData['drift_status'] ?? 'No evaluation';
    final Map<String, dynamic> shifts = _driftData['shifts_by_feature'] ?? {};

    Color driftColor = const Color(0xFF00F5D4); // Cyan (Safe)
    if (driftPct >= 65.0) {
      driftColor = const Color(0xFFFF2A6D); // Pink (Severe)
    } else if (driftPct >= 35.0) {
      driftColor = Colors.orangeAccent; // Orange (Moderate)
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              children: [
                const Icon(Icons.analytics_outlined, color: Colors.cyanAccent, size: 22),
                const SizedBox(width: 8),
                const Text(
                  'ADAPTIVE BEHAVIORAL DRIFT PROFILER',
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
              icon: const Icon(Icons.refresh, color: Colors.cyanAccent, size: 18),
              onPressed: () {
                setState(() => _isLoading = true);
                _loadDriftData();
              },
            ),
          ],
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            color: const Color(0xFF0F172A).withOpacity(0.90),
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: driftColor.withOpacity(0.2), width: 1.2),
          ),
          child: Column(
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    flex: 2,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'DRIFT STATUS INDICATOR',
                          style: TextStyle(color: Colors.grey[500], fontSize: 10, fontWeight: FontWeight.bold, letterSpacing: 0.5),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          status.toUpperCase(),
                          style: TextStyle(color: driftColor, fontSize: 16, fontWeight: FontWeight.bold, letterSpacing: 0.5),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          'Evaluating deviations between 6-hour rolling logs and established ML behavioral profiles.',
                          style: TextStyle(color: Colors.grey[400], fontSize: 11.5, height: 1.4),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    flex: 1,
                    child: Center(
                      child: AnimatedBuilder(
                        animation: _animController,
                        builder: (context, child) {
                          double value = _animController.value * driftPct;
                          return Stack(
                            alignment: Alignment.center,
                            children: [
                              SizedBox(
                                height: 90,
                                width: 90,
                                child: CircularProgressIndicator(
                                  value: value / 100.0,
                                  backgroundColor: const Color(0xFF1E293B),
                                  color: driftColor,
                                  strokeWidth: 8,
                                ),
                              ),
                              Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    '${value.toStringAsFixed(1)}%',
                                    style: const TextStyle(
                                      color: Colors.white,
                                      fontWeight: FontWeight.bold,
                                      fontSize: 16,
                                    ),
                                  ),
                                  Text(
                                    'DRIFT',
                                    style: TextStyle(
                                      color: Colors.grey[400],
                                      fontSize: 8,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                ],
                              ),
                            ],
                          );
                        },
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 24),
              const Divider(color: Color(0xFF334155), height: 1),
              const SizedBox(height: 16),
              Align(
                alignment: Alignment.centerLeft,
                child: Text(
                  'COMPARED PROFILE FEATURINGS DRIFTS',
                  style: TextStyle(
                    color: Colors.grey[400],
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                    letterSpacing: 0.8,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              if (shifts.isEmpty)
                Container(
                  padding: const EdgeInsets.all(16),
                  alignment: Alignment.center,
                  child: Text(
                    'No significant feature shifts recorded (Nominal Baseline).',
                    style: TextStyle(color: Colors.grey[600], fontSize: 11, fontStyle: FontStyle.italic),
                  ),
                )
              else
                ...shifts.entries.map((entry) {
                  final String featureName = entry.key;
                  final Map<String, dynamic> val = entry.value as Map<String, dynamic>;
                  final double baseline = (val['baseline'] as num).toDouble();
                  final double recent = (val['recent'] as num).toDouble();
                  final double deviation = (val['shift_deviation'] as num).toDouble();

                  Color devColor = const Color(0xFF00F5D4);
                  if (deviation >= 50.0) {
                    devColor = const Color(0xFFFF2A6D);
                  } else if (deviation >= 20.0) {
                    devColor = Colors.orangeAccent;
                  }

                  return Container(
                    margin: const EdgeInsets.only(bottom: 12),
                    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                    decoration: BoxDecoration(
                      color: const Color(0xFF1E293B).withOpacity(0.5),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: devColor.withOpacity(0.15), width: 1.0),
                    ),
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                featureName.replaceAll('_', ' ').toUpperCase(),
                                style: const TextStyle(color: Colors.white, fontSize: 11.5, fontWeight: FontWeight.bold),
                              ),
                              const SizedBox(height: 4),
                              Row(
                                children: [
                                  Text('Baseline: ${baseline.toStringAsFixed(2)}', style: TextStyle(color: Colors.grey[500], fontSize: 10)),
                                  const SizedBox(width: 12),
                                  Text('Recent: ${recent.toStringAsFixed(2)}', style: TextStyle(color: Colors.grey[300], fontSize: 10)),
                                ],
                              ),
                            ],
                          ),
                        ),
                        Column(
                          crossAxisAlignment: CrossAxisAlignment.end,
                          children: [
                            Text(
                              '+${deviation.toStringAsFixed(1)}%',
                              style: TextStyle(color: devColor, fontWeight: FontWeight.bold, fontSize: 13),
                            ),
                            Text(
                              'DEVIATION',
                              style: TextStyle(color: Colors.grey[600], fontSize: 8, fontWeight: FontWeight.bold),
                            ),
                          ],
                        ),
                      ],
                    ),
                  );
                }),
            ],
          ),
        ),
      ],
    );
  }
}
