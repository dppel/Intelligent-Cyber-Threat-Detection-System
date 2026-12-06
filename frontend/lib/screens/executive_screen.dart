import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import '../services/reporting_service.dart';
import '../widgets/strategic_risk_widget.dart';
import '../widgets/operational_recommendations_widget.dart';
import '../widgets/playbook_runner_widget.dart';
import '../widgets/behavioral_drift_widget.dart';
import '../widgets/forecasting_growth_widget.dart';
import '../widgets/governance_audit_widget.dart';

class ExecutiveScreen extends StatefulWidget {
  const ExecutiveScreen({super.key});

  @override
  State<ExecutiveScreen> createState() => _ExecutiveScreenState();
}

class _ExecutiveScreenState extends State<ExecutiveScreen> {
  bool _isLoading = true;
  String? _errorMessage;

  Map<String, dynamic> _kpis = {};
  bool _isGenerating = false;
  Map<String, dynamic>? _generatedReport;

  String _selectedSourceIp = '192.168.99.99';
  int _selectedIncidentId = 1;
  int _activePhase13Tab = 0;

  @override
  void initState() {
    super.initState();
    _fetchKpis();
  }

  Future<void> _fetchKpis() async {
    setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      // Direct HTTP integration to load SOC statistics
      final data = await ReportingService.generateExecutiveReport(); // returns report filepath & kpis
      setState(() {
        _kpis = data;
        _isLoading = false;
      });
    } catch (e) {
      setState(() {
        _errorMessage = e.toString();
        _isLoading = false;
      });
    }
  }

  Future<void> _triggerReportGeneration() async {
    setState(() {
      _isGenerating = true;
      _generatedReport = null;
    });

    try {
      final res = await ReportingService.generateExecutiveReport();
      setState(() {
        _generatedReport = res;
        _isGenerating = false;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Executive report compiled successfully!')),
      );
    } catch (e) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Report generation failed: $e')),
      );
      setState(() {
        _isGenerating = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isWideScreen = MediaQuery.of(context).size.width > 900;

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: _isLoading
          ? const Center(child: CircularProgressIndicator(color: Color(0xFF3B82F6)))
          : _errorMessage != null
              ? Center(
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const Icon(Icons.error_outline, color: Colors.redAccent, size: 48),
                      const SizedBox(height: 16),
                      Text('REPORTS CONSOLE ERROR', style: GoogleFonts.orbitron(color: Colors.white, fontSize: 14, fontWeight: FontWeight.bold)),
                      const SizedBox(height: 8),
                      Text(_errorMessage!, style: const TextStyle(color: Color(0xFF64748B))),
                      const SizedBox(height: 16),
                      ElevatedButton(onPressed: _fetchKpis, child: const Text('RETRY QUERY')),
                    ],
                  ),
                )
              : SingleChildScrollView(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      _buildHeader(theme),
                      const SizedBox(height: 24),
                      const StrategicRiskWidget(),
                      const SizedBox(height: 24),
                      _buildKpiGrid(isWideScreen),
                      const SizedBox(height: 24),
                      _buildTriageControls(theme),
                      const SizedBox(height: 24),
                      _buildPhase13Tabs(theme),
                      const SizedBox(height: 24),
                      if (isWideScreen)
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Expanded(child: PlaybookRunnerWidget(incidentId: _selectedIncidentId)),
                            const SizedBox(width: 20),
                            Expanded(child: OperationalRecommendationsWidget(sourceIp: _selectedSourceIp)),
                          ],
                        )
                      else ...[
                        PlaybookRunnerWidget(incidentId: _selectedIncidentId),
                        const SizedBox(height: 24),
                        OperationalRecommendationsWidget(sourceIp: _selectedSourceIp),
                      ],
                      const SizedBox(height: 24),
                      if (isWideScreen)
                        Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Expanded(flex: 3, child: _buildReportingConsole(theme)),
                            const SizedBox(width: 20),
                            Expanded(flex: 2, child: _buildSeverityPieDistribution(theme)),
                          ],
                        )
                      else ...[
                        _buildReportingConsole(theme),
                        const SizedBox(height: 24),
                        _buildSeverityPieDistribution(theme),
                      ],
                    ],
                  ),
                ),
    );
  }

  Widget _buildHeader(ThemeData theme) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'SOC C-LEVEL EXECUTIVE REPORTING',
              style: theme.textTheme.bodyMedium?.copyWith(
                color: const Color(0xFF3B82F6),
                fontWeight: FontWeight.bold,
                letterSpacing: 1.5,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              'Performance & Compliance',
              style: theme.textTheme.headlineSmall?.copyWith(
                color: Colors.white,
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
        IconButton(
          onPressed: _fetchKpis,
          icon: const Icon(Icons.refresh, color: Color(0xFF64748B)),
          tooltip: 'Sync KPIs',
        ),
      ],
    );
  }

  Widget _buildKpiGrid(bool isWideScreen) {
    // Read raw operational states
    // Wait, let's safely read keys from kpis dict
    // Since kpis might be the report generation response, let's fall back gracefully
    final total = _kpis['incidents']?['total'] ?? 0;
    final resolved = _kpis['incidents']?['resolved'] ?? 0;
    final ratio = _kpis['incidents']?['mitigation_ratio_percentage'] ?? 100.0;
    final mttm = _kpis['operational_efficiency']?['mean_time_to_mitigate_minutes'] ?? 0.0;

    return GridView.count(
      crossAxisCount: isWideScreen ? 4 : 2,
      crossAxisSpacing: 16,
      mainAxisSpacing: 16,
      shrinkWrap: true,
      childAspectRatio: 1.6,
      physics: const NeverScrollableScrollPhysics(),
      children: [
        _buildKpiCard(
          title: 'TOTAL CASES',
          value: '$total',
          subtitle: 'Active & resolved tickets',
          color: const Color(0xFF3B82F6),
          icon: Icons.assignment_turned_in_outlined,
        ),
        _buildKpiCard(
          title: 'RESOLVED CASES',
          value: '$resolved',
          subtitle: 'Tickets closed cleanly',
          color: const Color(0xFF10B981),
          icon: Icons.check_circle_outlined,
        ),
        _buildKpiCard(
          title: 'RESOLUTION RATE',
          value: '${ratio.toStringAsFixed(1)}%',
          subtitle: 'Mitigation efficiency SLA',
          color: const Color(0xFF8B5CF6),
          icon: Icons.trending_up,
        ),
        _buildKpiCard(
          title: 'MTTM CLOCK',
          value: '${mttm.toStringAsFixed(1)} Mins',
          subtitle: 'Mean Time to Mitigate',
          color: const Color(0xFFEF4444),
          icon: Icons.hourglass_empty_outlined,
        ),
      ],
    );
  }

  Widget _buildKpiCard({
    required String title,
    required String value,
    required String subtitle,
    required Color color,
    required IconData icon,
  }) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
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
                style: const TextStyle(color: Color(0xFF64748B), fontSize: 10, fontWeight: FontWeight.bold, letterSpacing: 1.0),
              ),
              Icon(icon, color: color, size: 16),
            ],
          ),
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                value,
                style: GoogleFonts.orbitron(color: Colors.white, fontSize: 18, fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 4),
              Text(
                subtitle,
                style: const TextStyle(color: Color(0xFF475569), fontSize: 10),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildReportingConsole(ThemeData theme) {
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
              const Icon(Icons.picture_as_pdf_outlined, color: Color(0xFFEF4444), size: 18),
              const SizedBox(width: 8),
              Text(
                'EXECUTIVE DOCUMENT COMPILER',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          const Text(
            'Compile overall SOC recovery matrices, severity breakdowns, and quarantines lists. '
            'The platform will generate a C-level executive report in double-column PDF or responsive cyber-styled standalone HTML formats.',
            style: TextStyle(color: Color(0xFF94A3B8), fontSize: 11),
          ),
          const SizedBox(height: 24),
          Row(
            children: [
              ElevatedButton.icon(
                onPressed: _isGenerating ? null : _triggerReportGeneration,
                style: ElevatedButton.styleFrom(
                  backgroundColor: const Color(0xFFEF4444),
                  padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
                ),
                icon: _isGenerating
                    ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                    : const Icon(Icons.build_outlined, color: Colors.white, size: 16),
                label: Text(
                  _isGenerating ? 'COMPILING REPORT...' : 'GENERATE REPORT',
                  style: GoogleFonts.orbitron(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
                ),
              ),
            ],
          ),
          if (_generatedReport != null) ...[
            const SizedBox(height: 24),
            _buildReportDownloadPill(),
          ],
        ],
      ),
    );
  }

  Widget _buildReportDownloadPill() {
    final filename = _generatedReport!['filename'] ?? '';
    final downloadUrl = ReportingService.getDownloadUrl(filename);
    final isPdf = filename.toString().endsWith('.pdf');

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF131B2E),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                isPdf ? Icons.picture_as_pdf : Icons.html_outlined,
                color: isPdf ? const Color(0xFFEF4444) : const Color(0xFF3B82F6),
                size: 16,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  filename.toString(),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          const Text(
            'The compiled executive document is ready. To view or print, download the asset directly from the API endpoint using the address below:',
            style: TextStyle(color: Color(0xFF64748B), fontSize: 10),
          ),
          const SizedBox(height: 10),
          SelectableText(
            downloadUrl,
            style: GoogleFonts.sourceCodePro(color: const Color(0xFF10B981), fontSize: 10, fontWeight: FontWeight.bold),
          ),
        ],
      ),
    );
  }

  Widget _buildSeverityPieDistribution(ThemeData theme) {
    // Safe parse incident severity breakdown
    final sev = _kpis['incident_severity_breakdown'] ?? {};
    final crit = sev['critical'] ?? 0;
    final high = sev['high'] ?? 0;
    final med = sev['medium'] ?? 0;
    final low = sev['low'] ?? 0;

    final total = crit + high + med + low;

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
              const Icon(Icons.pie_chart_outline_outlined, color: Color(0xFF8B5CF6), size: 18),
              const SizedBox(width: 8),
              Text(
                'INCIDENTS SEVERITY DISTRIBUTION',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (total == 0)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 40.0),
              child: Center(
                child: Text('No active severity tickets in database catalog.', style: TextStyle(color: Color(0xFF475569))),
              ),
            )
          else
            Column(
              children: [
                _buildSeverityBarRow('CRITICAL SEVERITY', crit, total, const Color(0xFFEF4444)),
                const SizedBox(height: 12),
                _buildSeverityBarRow('HIGH SEVERITY', high, total, const Color(0xFFF59E0B)),
                const SizedBox(height: 12),
                _buildSeverityBarRow('MEDIUM SEVERITY', med, total, const Color(0xFF3B82F6)),
                const SizedBox(height: 12),
                _buildSeverityBarRow('LOW SEVERITY', low, total, const Color(0xFF10B981)),
              ],
            ),
        ],
      ),
    );
  }

  Widget _buildSeverityBarRow(String title, int count, int total, Color color) {
    final pct = total == 0 ? 0.0 : (count / total);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(title, style: const TextStyle(color: Color(0xFF64748B), fontSize: 9, fontWeight: FontWeight.bold, letterSpacing: 0.5)),
            Text('$count Cases (${(pct * 100).toStringAsFixed(1)}%)', style: TextStyle(color: color, fontSize: 10, fontWeight: FontWeight.bold)),
          ],
        ),
        const SizedBox(height: 6),
        // Mini progress bar
        ClipRRect(
          borderRadius: BorderRadius.circular(10),
          child: LinearProgressIndicator(
            value: pct,
            backgroundColor: const Color(0xFF131B2E),
            valueColor: AlwaysStoppedAnimation<Color>(color),
            minHeight: 6,
          ),
        ),
      ],
    );
  }

  Widget _buildTriageControls(ThemeData theme) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: Colors.cyanAccent.withOpacity(0.15), width: 1.2),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.settings_input_component, color: Colors.cyanAccent, size: 18),
              const SizedBox(width: 8),
              Text(
                'SOC ACTIVE DEPLOYMENT TRIAGE TARGETS',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 11,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 0.8,
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              Expanded(
                child: TextField(
                  style: const TextStyle(color: Colors.white, fontSize: 13),
                  decoration: InputDecoration(
                    labelText: 'TARGET HOST IP',
                    labelStyle: GoogleFonts.orbitron(color: const Color(0xFF64748B), fontSize: 9, fontWeight: FontWeight.bold),
                    enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.cyanAccent.withOpacity(0.3))),
                    focusedBorder: const UnderlineInputBorder(borderSide: BorderSide(color: Colors.cyanAccent)),
                  ),
                  controller: TextEditingController(text: _selectedSourceIp),
                  onSubmitted: (val) {
                    setState(() {
                      _selectedSourceIp = val;
                    });
                  },
                ),
              ),
              const SizedBox(width: 24),
              Expanded(
                child: TextField(
                  style: const TextStyle(color: Colors.white, fontSize: 13),
                  decoration: InputDecoration(
                    labelText: 'ACTIVE INCIDENT TICKET ID',
                    labelStyle: GoogleFonts.orbitron(color: const Color(0xFF64748B), fontSize: 9, fontWeight: FontWeight.bold),
                    enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.deepPurpleAccent.withOpacity(0.3))),
                    focusedBorder: const UnderlineInputBorder(borderSide: BorderSide(color: Colors.deepPurpleAccent)),
                  ),
                  controller: TextEditingController(text: _selectedIncidentId.toString()),
                  onSubmitted: (val) {
                    final id = int.tryParse(val);
                    if (id != null) {
                      setState(() {
                        _selectedIncidentId = id;
                      });
                    }
                  },
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildPhase13Tabs(ThemeData theme) {
    Widget activeWidget;
    switch (_activePhase13Tab) {
      case 0:
        activeWidget = BehavioralDriftWidget(sourceIp: _selectedSourceIp);
        break;
      case 1:
        activeWidget = ForecastingGrowthWidget(sourceIp: _selectedSourceIp);
        break;
      case 2:
        activeWidget = GovernanceAuditWidget(sourceIp: _selectedSourceIp);
        break;
      default:
        activeWidget = BehavioralDriftWidget(sourceIp: _selectedSourceIp);
    }

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A).withOpacity(0.4),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'PHASE 13 COGNITIVE INTEL & COMPLIANCE GOVERNANCE',
            style: GoogleFonts.orbitron(
              color: const Color(0xFF3B82F6),
              fontSize: 10,
              fontWeight: FontWeight.bold,
              letterSpacing: 1.2,
            ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 10.0,
            runSpacing: 10.0,
            children: [
              _buildTabButton('BEHAVIOR DRIFT', 0, Icons.shuffle),
              _buildTabButton('THREAT FORECAST', 1, Icons.timeline),
              _buildTabButton('GOVERNANCE AUDIT', 2, Icons.gavel),
            ],
          ),
          const SizedBox(height: 20),
          AnimatedSwitcher(
            duration: const Duration(milliseconds: 300),
            child: KeyedSubtree(
              key: ValueKey<int>(_activePhase13Tab),
              child: activeWidget,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildTabButton(String label, int index, IconData icon) {
    final isActive = _activePhase13Tab == index;
    final activeColor = index == 0 
        ? Colors.cyanAccent 
        : (index == 1 ? Colors.pinkAccent : Colors.purpleAccent);

    return InkWell(
      onTap: () {
        setState(() {
          _activePhase13Tab = index;
        });
      },
      borderRadius: BorderRadius.circular(8),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        decoration: BoxDecoration(
          color: isActive ? activeColor.withOpacity(0.12) : const Color(0xFF0F172A),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
            color: isActive ? activeColor : const Color(0xFF1E293B),
            width: 1.2,
          ),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, color: isActive ? activeColor : Colors.grey, size: 14),
            const SizedBox(width: 8),
            Text(
              label,
              style: GoogleFonts.orbitron(
                color: isActive ? Colors.white : Colors.grey,
                fontSize: 9.5,
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
