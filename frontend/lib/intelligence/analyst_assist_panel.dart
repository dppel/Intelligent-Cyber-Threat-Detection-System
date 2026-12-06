import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import '../services/intelligence_service.dart';

class AnalystAssistPanel extends StatefulWidget {
  final String sourceIp;

  const AnalystAssistPanel({super.key, required this.sourceIp});

  @override
  State<AnalystAssistPanel> createState() => _AnalystAssistPanelState();
}

class _AnalystAssistPanelState extends State<AnalystAssistPanel> {
  bool _isLoading = true;
  String? _error;

  Map<String, dynamic>? _baseline;
  Map<String, dynamic>? _priority;
  Map<String, dynamic>? _hints;
  Map<String, dynamic>? _narrative;

  @override
  void initState() {
    super.initState();
    _loadIntelligenceData();
  }

  @override
  void didUpdateWidget(covariant AnalystAssistPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sourceIp != widget.sourceIp) {
      _loadIntelligenceData();
    }
  }

  Future<void> _loadIntelligenceData() async {
    setState(() {
      _isLoading = true;
      _error = null;
    });

    try {
      final futures = await Future.wait([
        IntelligenceService.fetchBehaviorBaseline(widget.sourceIp),
        IntelligenceService.fetchPrioritizedRisk(widget.sourceIp),
        IntelligenceService.fetchInvestigationHints(widget.sourceIp),
        IntelligenceService.fetchThreatNarrative(widget.sourceIp),
      ]);

      setState(() {
        _baseline = futures[0] as Map<String, dynamic>;
        _priority = futures[1] as Map<String, dynamic>;
        _hints = futures[2] as Map<String, dynamic>;
        _narrative = futures[3] as Map<String, dynamic>;
        _isLoading = false;
      });
    } catch (e) {
      setState(() {
        _error = e.toString();
        _isLoading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return const Center(
        child: Padding(
          padding: EdgeInsets.all(32.0),
          child: CircularProgressIndicator(color: Color(0xFF8B5CF6)),
        ),
      );
    }

    if (_error != null) {
      return Container(
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: const Color(0xFF1E1E2E),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: Colors.redAccent.withOpacity(0.3)),
        ),
        child: Column(
          children: [
            const Icon(Icons.error_outline, color: Colors.redAccent, size: 36),
            const SizedBox(height: 8),
            Text(
              'COGNITIVE ENGINE OFFLINE',
              style: GoogleFonts.orbitron(color: Colors.redAccent, fontWeight: FontWeight.bold, fontSize: 13),
            ),
            const SizedBox(height: 4),
            Text(
              _error!,
              style: const TextStyle(color: Color(0xFF64748B), fontSize: 11),
              textAlign: TextAlign.center,
            ),
          ],
        ),
      );
    }

    final pScore = _priority?['prioritization_score'] ?? 0.0;
    final uTier = _priority?['urgency_tier'] ?? 'Low';
    final tierColor = _getTierColor(uTier);

    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // 1. Unified Risk Prioritization Summary Widget
          _buildPrioritizationBanner(pScore, uTier, tierColor),
          const SizedBox(height: 16),

          // 2. Natural language Threat narrative
          _buildNarrativeCard(),
          const SizedBox(height: 16),

          // 3. Behavioral baseline metrics
          _buildBaselineGrid(),
          const SizedBox(height: 16),

          // 4. Proactive SOC Analyst Hints
          _buildHintsChecklist(),
        ],
      ),
    );
  }

  Widget _buildPrioritizationBanner(double score, String tier, Color color) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          colors: [
            color.withOpacity(0.15),
            const Color(0xFF0F172A),
          ],
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
        ),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withOpacity(0.4), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: color.withOpacity(0.08),
            blurRadius: 16,
            spreadRadius: 2,
          ),
        ],
      ),
      child: Row(
        children: [
          // Orbital gauge score
          Stack(
            alignment: Alignment.center,
            children: [
              SizedBox(
                width: 70,
                height: 70,
                child: CircularProgressIndicator(
                  value: score / 100,
                  strokeWidth: 6,
                  color: color,
                  backgroundColor: const Color(0xFF1E293B),
                ),
              ),
              Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    score.toStringAsFixed(0),
                    style: GoogleFonts.orbitron(
                      color: Colors.white,
                      fontSize: 18,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  Text(
                    'PRIORITY',
                    style: GoogleFonts.orbitron(
                      color: const Color(0xFF64748B),
                      fontSize: 7,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(width: 20),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'PRIORITIZED URGENCY TIER',
                  style: GoogleFonts.orbitron(
                    color: color,
                    fontSize: 10,
                    fontWeight: FontWeight.bold,
                    letterSpacing: 1.0,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  tier.toUpperCase(),
                  style: GoogleFonts.orbitron(
                    color: Colors.white,
                    fontSize: 22,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 1.5,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  'Priority score combines ML probability, unsupervised outlier confidence, rule triggers, and sequence drift.',
                  style: TextStyle(
                    color: const Color(0xFF94A3B8).withOpacity(0.8),
                    fontSize: 10,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildNarrativeCard() {
    final narrative = _narrative?['narrative'] ?? 'Generating AI threat narrative...';
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF1E1E38).withOpacity(0.7),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF3B2E5C).withOpacity(0.6)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.psychology_outlined, color: Color(0xFFC084FC), size: 20),
              const SizedBox(width: 8),
              Text(
                'AI COGNITIVE NARRATIVE SUMMARY',
                style: GoogleFonts.orbitron(
                  color: const Color(0xFFE2E8F0),
                  fontSize: 11,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 0.5,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            narrative,
            style: const TextStyle(
              color: Color(0xFFCBD5E1),
              fontSize: 12,
              height: 1.5,
              fontWeight: FontWeight.w500,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBaselineGrid() {
    final observed = _baseline?['total_events_observed'] ?? 0;
    final oohRatio = _baseline?['temporal_deviation_ratio'] ?? 0.0;
    final driftScore = _baseline?['sequence_drift_score'] ?? 0.0;
    final status = _baseline?['baseline_status'] ?? 'Stable';

    final isDrift = status == 'Anomalous Drift';
    final statusColor = isDrift ? const Color(0xFFEF4444) : (status == 'Mild Deviation' ? const Color(0xFFF59E0B) : const Color(0xFF10B981));

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'ADAPTIVE BEHAVIORAL PROFILE BASELINE',
          style: GoogleFonts.orbitron(
            color: const Color(0xFF64748B),
            fontSize: 10,
            fontWeight: FontWeight.bold,
          ),
        ),
        const SizedBox(height: 10),
        GridView.count(
          crossAxisCount: 2,
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          crossAxisSpacing: 12,
          mainAxisSpacing: 12,
          childAspectRatio: 1.6,
          children: [
            _buildMetricTile('Events Observed', observed.toString(), Icons.analytics_outlined, const Color(0xFF3B82F6)),
            _buildMetricTile('Out of Hours Ratio', '${(oohRatio * 100).toStringAsFixed(1)}%', Icons.dark_mode_outlined, const Color(0xFFF59E0B)),
            _buildMetricTile('Sequence Drift', '${(driftScore * 100).toStringAsFixed(0)}%', Icons.show_chart_outlined, const Color(0xFFEC4899)),
            _buildMetricTile('Baseline Status', status.toUpperCase(), Icons.shield_outlined, statusColor),
          ],
        ),
      ],
    );
  }

  Widget _buildMetricTile(String title, String val, IconData icon, Color color) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: const Color(0xFF1E293B), width: 0.5),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                title.toUpperCase(),
                style: GoogleFonts.orbitron(color: const Color(0xFF64748B), fontSize: 8, fontWeight: FontWeight.bold),
              ),
              Icon(icon, color: color.withOpacity(0.7), size: 14),
            ],
          ),
          const Spacer(),
          Text(
            val,
            style: GoogleFonts.orbitron(
              color: Colors.white,
              fontSize: 14,
              fontWeight: FontWeight.w800,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildHintsChecklist() {
    final checklist = _hints?['checklist'] as List<dynamic>? ?? [];
    final actions = _hints?['recommended_actions'] as List<dynamic>? ?? [];
    final assessment = _hints?['severity_assessment'] ?? 'Routine Review';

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
              const Icon(Icons.rule_folder_outlined, color: Color(0xFF10B981), size: 18),
              const SizedBox(width: 8),
              Text(
                'PROACTIVE FORENSIC CHECKLIST & MITIGATION',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 11,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            'ASSESSMENT: $assessment',
            style: GoogleFonts.orbitron(
              color: const Color(0xFF94A3B8),
              fontSize: 9,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 12),
          const Text(
            'Forensic Checklist Tasks:',
            style: TextStyle(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 6),
          ...checklist.map((c) => Padding(
                padding: const EdgeInsets.symmetric(vertical: 4.0),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Icon(Icons.check_box_outline_blank, color: Color(0xFF3B82F6), size: 12),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        c.toString(),
                        style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 10),
                      ),
                    ),
                  ],
                ),
              )),
          const SizedBox(height: 16),
          const Text(
            'Action Plan / Next Steps:',
            style: TextStyle(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 6),
          ...actions.map((a) => Padding(
                padding: const EdgeInsets.symmetric(vertical: 4.0),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Icon(Icons.arrow_forward, color: Color(0xFFEF4444), size: 12),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        a.toString(),
                        style: const TextStyle(color: Color(0xFFCBD5E1), fontSize: 10, fontWeight: FontWeight.w500),
                      ),
                    ),
                  ],
                ),
              )),
        ],
      ),
    );
  }

  Color _getTierColor(String tier) {
    final t = tier.toLowerCase();
    if (t.contains('crit')) return const Color(0xFFEF4444);
    if (t.contains('high')) return const Color(0xFFF59E0B);
    if (t.contains('med')) return const Color(0xFF3B82F6);
    return const Color(0xFF10B981);
  }
}
