import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import '../services/intelligence_service.dart';

class ForensicScreen extends StatefulWidget {
  const ForensicScreen({super.key});

  @override
  State<ForensicScreen> createState() => _ForensicScreenState();
}

class _ForensicScreenState extends State<ForensicScreen> {
  bool _isLoading = true;
  String? _errorMessage;

  List<dynamic> _insights = [];
  List<dynamic> _campaigns = [];

  @override
  void initState() {
    super.initState();
    _fetchCorrelations();
  }

  Future<void> _fetchCorrelations() async {
    setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      final results = await Future.wait([
        IntelligenceService.fetchInsights(),
        IntelligenceService.fetchCorrelations(),
      ]);

      setState(() {
        _insights = results[0];
        _campaigns = results[1];
        _isLoading = false;
      });
    } catch (e) {
      setState(() {
        _errorMessage = e.toString();
        _isLoading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isWideScreen = MediaQuery.of(context).size.width > 1100;

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: RefreshIndicator(
        onRefresh: _fetchCorrelations,
        color: const Color(0xFF3B82F6),
        backgroundColor: const Color(0xFF0F172A),
        child: _isLoading
            ? const Center(child: CircularProgressIndicator(color: Color(0xFF3B82F6)))
            : _errorMessage != null
                ? Center(
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        const Icon(Icons.error_outline, color: Colors.redAccent, size: 48),
                        const SizedBox(height: 16),
                        Text('FORENSIC ANALYTICS ERROR', style: GoogleFonts.orbitron(color: Colors.white, fontSize: 14, fontWeight: FontWeight.bold)),
                        const SizedBox(height: 8),
                        Text(_errorMessage!, style: const TextStyle(color: Color(0xFF64748B))),
                        const SizedBox(height: 16),
                        ElevatedButton(onPressed: _fetchCorrelations, child: const Text('RETRY QUERY')),
                      ],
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
                        if (isWideScreen)
                          Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Expanded(flex: 3, child: _buildCorrelatedCampaigns(theme)),
                              const SizedBox(width: 20),
                              Expanded(flex: 2, child: _buildProactiveHighlights(theme)),
                            ],
                          )
                        else ...[
                          _buildCorrelatedCampaigns(theme),
                          const SizedBox(height: 24),
                          _buildProactiveHighlights(theme),
                        ],
                      ],
                    ),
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
              'PROACTIVE INTELLIGENCE & CORRELATION',
              style: theme.textTheme.bodyMedium?.copyWith(
                color: const Color(0xFF3B82F6),
                fontWeight: FontWeight.bold,
                letterSpacing: 1.5,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              'Forensic Analytics Explorer',
              style: theme.textTheme.headlineSmall?.copyWith(
                color: Colors.white,
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
        IconButton(
          onPressed: _fetchCorrelations,
          icon: const Icon(Icons.refresh, color: Color(0xFF64748B)),
          tooltip: 'Refresh Intelligence Probes',
        ),
      ],
    );
  }

  Widget _buildCorrelatedCampaigns(ThemeData theme) {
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
                  const Icon(Icons.group_work_outlined, color: Color(0xFF8B5CF6), size: 18),
                  const SizedBox(width: 8),
                  Text(
                    'CORRELATED ATTACK CAMPAIGNS',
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
                  '${_campaigns.length} Campaigns',
                  style: const TextStyle(color: Color(0xFF8B5CF6), fontSize: 10, fontWeight: FontWeight.bold),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (_campaigns.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 40.0),
              child: Center(
                child: Text('No active correlated multi-step cyber campaigns detected.', style: TextStyle(color: Color(0xFF475569))),
              ),
            )
          else
            ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _campaigns.length,
              separatorBuilder: (_, __) => const SizedBox(height: 16),
              itemBuilder: (context, index) {
                final c = _campaigns[index];
                final id = c['campaign_id'];
                final ip = c['source_ip'];
                final type = c['campaign_type'];
                final score = c['score'];
                final rules = c['rules_linked'] as List<dynamic>? ?? [];
                final desc = c['description'];
                final severityColor = _getSeverityColor(c['severity']);

                return Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: const Color(0xFF131B2E),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(
                      color: severityColor.withOpacity(0.2),
                      width: 1,
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Row(
                            children: [
                              Text(
                                id.toString().toUpperCase(),
                                style: GoogleFonts.orbitron(color: Colors.white, fontSize: 12, fontWeight: FontWeight.bold),
                              ),
                              const SizedBox(width: 8),
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                                decoration: BoxDecoration(
                                  color: severityColor.withOpacity(0.1),
                                  borderRadius: BorderRadius.circular(4),
                                ),
                                child: Text(
                                  c['severity'].toString().toUpperCase(),
                                  style: TextStyle(color: severityColor, fontSize: 8, fontWeight: FontWeight.bold),
                                ),
                              ),
                            ],
                          ),
                          Text(
                            'RISK: ${score.toStringAsFixed(1)}%',
                            style: GoogleFonts.orbitron(color: severityColor, fontSize: 13, fontWeight: FontWeight.bold),
                          ),
                        ],
                      ),
                      const SizedBox(height: 10),
                      Text(
                        type.toString(),
                        style: const TextStyle(color: Colors.white, fontSize: 13, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'Target IP: $ip | logs events correlated: ${c['events_count']}',
                        style: const TextStyle(color: Color(0xFF64748B), fontSize: 10),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        desc.toString(),
                        style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 11),
                      ),
                      const SizedBox(height: 12),
                      Text(
                        'HEURISTIC CRITERIA VIOLATED:',
                        style: GoogleFonts.orbitron(color: const Color(0xFF64748B), fontSize: 8, fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        children: rules.map((rule) {
                          return Chip(
                            label: Text(rule.toString(), style: const TextStyle(fontSize: 9, color: Colors.white)),
                            backgroundColor: const Color(0xFF1E293B),
                            padding: EdgeInsets.zero,
                            materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                          );
                        }).toList(),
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

  Widget _buildProactiveHighlights(ThemeData theme) {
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
              const Icon(Icons.tips_and_updates_outlined, color: Color(0xFF10B981), size: 18),
              const SizedBox(width: 8),
              Text(
                'PROACTIVE SECURITY INSIGHTS',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (_insights.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 40.0),
              child: Center(
                child: Text('No security insights analyzed at this stage.', style: TextStyle(color: Color(0xFF475569))),
              ),
            )
          else
            ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _insights.length,
              separatorBuilder: (_, __) => const SizedBox(height: 12),
              itemBuilder: (context, index) {
                final ins = _insights[index];
                final title = ins['title'];
                final desc = ins['description'];
                final category = ins['category'];
                final impact = ins['impact_level'] ?? 'Info';
                final impactColor = _getSeverityColor(impact);

                return Container(
                  padding: const EdgeInsets.all(12),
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
                          color: impactColor.withOpacity(0.1),
                          shape: BoxShape.circle,
                        ),
                        child: Icon(
                          _getCategoryIcon(category),
                          color: impactColor,
                          size: 14,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                Expanded(
                                  child: Text(
                                    title.toString().toUpperCase(),
                                    style: const TextStyle(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
                                  ),
                                ),
                                Container(
                                  padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
                                  decoration: BoxDecoration(
                                    color: impactColor.withOpacity(0.08),
                                    borderRadius: BorderRadius.circular(4),
                                  ),
                                  child: Text(
                                    impact.toString().toUpperCase(),
                                    style: TextStyle(color: impactColor, fontSize: 7, fontWeight: FontWeight.bold),
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 4),
                            Text(
                              desc.toString(),
                              style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 10),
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

  Color _getSeverityColor(dynamic severity) {
    final s = severity.toString().toLowerCase();
    if (s.contains('crit') || s.contains('high')) return const Color(0xFFEF4444);
    if (s.contains('med') || s.contains('warn')) return const Color(0xFFF59E0B);
    if (s.contains('info') || s.contains('low')) return const Color(0xFF10B981);
    return const Color(0xFF3B82F6);
  }

  IconData _getCategoryIcon(dynamic category) {
    final c = category.toString().toLowerCase();
    if (c.contains('mitig') || c.contains('quarant')) return Icons.gpp_maybe_outlined;
    if (c.contains('behav')) return Icons.fingerprint;
    if (c.contains('data')) return Icons.storage_outlined;
    if (c.contains('trend')) return Icons.trending_up;
    return Icons.notifications_none;
  }
}
