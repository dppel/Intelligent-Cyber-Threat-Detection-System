import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/analytics_provider.dart';
import '../widgets/analytics_card.dart';
import '../widgets/analytics_chart.dart';
import '../widgets/threat_badge.dart';

class DashboardScreen extends StatelessWidget {
  const DashboardScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final provider = Provider.of<AnalyticsProvider>(context);

    // Dynamic metrics extraction
    final stats = provider.analyticsData.anomalyStatistics;
    final totalSuspicious = provider.analyticsData.totalSuspiciousEvents;
    final authDetected = stats['auth_anomalies_detected'] ?? 0;
    final authTotal = stats['auth_profiles_scanned'] ?? 0;
    final netDetected = stats['network_anomalies_detected'] ?? 0;
    final netTotal = stats['network_profiles_scanned'] ?? 0;

    // Filter high priority items (Critical & High)
    final priorityThreats = provider.threatsList
        .where((t) => t.riskTier.toLowerCase() == 'critical' || t.riskTier.toLowerCase() == 'high')
        .toList();

    return RefreshIndicator(
      onRefresh: () => provider.loadDashboardData(),
      color: const Color(0xFF60A5FA),
      backgroundColor: const Color(0xFF1E293B),
      child: SingleChildScrollView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Header panel
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'AI THREAT MONITORING',
                      style: theme.textTheme.bodyMedium?.copyWith(
                        color: const Color(0xFF60A5FA),
                        fontWeight: FontWeight.bold,
                        letterSpacing: 1.5,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Security Operations Center',
                      style: theme.textTheme.headlineSmall?.copyWith(
                        color: Colors.white,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ],
                ),
                // System Status Widget
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  decoration: BoxDecoration(
                    color: const Color(0xFF10B981).withOpacity(0.12),
                    borderRadius: BorderRadius.circular(30),
                    border: Border.all(
                      color: const Color(0xFF10B981).withOpacity(0.4),
                      width: 1,
                    ),
                  ),
                  child: Row(
                    children: [
                      Container(
                        width: 8,
                        height: 8,
                        decoration: const BoxDecoration(
                          color: Color(0xFF10B981),
                          shape: BoxShape.circle,
                          boxShadow: [
                            BoxShadow(
                              color: Color(0xFF10B981),
                              blurRadius: 6,
                              spreadRadius: 2,
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 8),
                      const Text(
                        'SYSTEM SECURE',
                        style: TextStyle(
                          color: Color(0xFF10B981),
                          fontSize: 10,
                          fontWeight: FontWeight.bold,
                          letterSpacing: 0.5,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 24),

            // Top Telemetry Cards Layout
            GridView.count(
              crossAxisCount: MediaQuery.of(context).size.width > 900 ? 4 : 2,
              crossAxisSpacing: 16,
              mainAxisSpacing: 16,
              shrinkWrap: true,
              childAspectRatio: 1.6,
              physics: const NeverScrollableScrollPhysics(),
              children: [
                AnalyticsCard(
                  title: 'SUSPICIOUS EVENTS',
                  value: '$totalSuspicious',
                  icon: Icons.warning_amber_rounded,
                  accentColor: const Color(0xFFF59E0B),
                  subtitle: 'Total signature triggers',
                ),
                AnalyticsCard(
                  title: 'AUTH ANOMALIES',
                  value: '$authDetected',
                  icon: Icons.vpn_key_outlined,
                  accentColor: const Color(0xFF3B82F6),
                  subtitle: 'Out of $authTotal user profiles',
                ),
                AnalyticsCard(
                  title: 'NETWORK ANOMALIES',
                  value: '$netDetected',
                  icon: Icons.lan_outlined,
                  accentColor: const Color(0xFF8B5CF6),
                  subtitle: 'Out of $netTotal endpoint profiles',
                ),
                AnalyticsCard(
                  title: 'CRITICAL THREATS',
                  value: '${priorityThreats.length}',
                  icon: Icons.gpp_bad_outlined,
                  accentColor: const Color(0xFFEF4444),
                  subtitle: 'Urgent SOC interventions',
                ),
              ],
            ),
            
            // Real-Time Ingestion Event Ticker
            if (provider.recentEvents.isNotEmpty) ...[
              const SizedBox(height: 24),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: const Color(0xFF0F172A),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: const Color(0xFF3B82F6).withOpacity(0.4),
                    width: 1.0,
                  ),
                  boxShadow: [
                    BoxShadow(
                      color: const Color(0xFF3B82F6).withOpacity(0.15),
                      blurRadius: 8,
                      spreadRadius: 1,
                    ),
                  ],
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        const Row(
                          children: [
                            Icon(Icons.wifi_tethering, color: Color(0xFF60A5FA), size: 16),
                            SizedBox(width: 8),
                            Text(
                              'LIVE TELEMETRY STREAM',
                              style: TextStyle(
                                color: Color(0xFF60A5FA),
                                fontSize: 11,
                                fontWeight: FontWeight.bold,
                                letterSpacing: 1.0,
                              ),
                            ),
                          ],
                        ),
                        Text(
                          'Avg Latency: ${provider.recentEvents.first['performance']?['average_latency_ms'] ?? '0.0'} ms',
                          style: const TextStyle(
                            color: Color(0xFF94A3B8),
                            fontSize: 11,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    SizedBox(
                      height: 48,
                      child: ListView.builder(
                        scrollDirection: Axis.horizontal,
                        itemCount: provider.recentEvents.length,
                        itemBuilder: (context, index) {
                          final ev = provider.recentEvents[index];
                          final isAuth = ev['log_type'] == 'auth';
                          return Container(
                            margin: const EdgeInsets.only(right: 12),
                            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                            decoration: BoxDecoration(
                              color: const Color(0xFF1E293B),
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(
                                color: const Color(0xFF475569),
                                width: 0.5,
                              ),
                            ),
                            child: Row(
                              children: [
                                Container(
                                  width: 6,
                                  height: 6,
                                  decoration: BoxDecoration(
                                    color: isAuth ? const Color(0xFF3B82F6) : const Color(0xFF8B5CF6),
                                    shape: BoxShape.circle,
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  ev['source_ip'] ?? '0.0.0.0',
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontSize: 12,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(width: 6),
                                Text(
                                  isAuth ? 'AUTH' : 'NET',
                                  style: TextStyle(
                                    color: isAuth ? const Color(0xFF93C5FD) : const Color(0xFFC084FC),
                                    fontSize: 10,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  '${ev['latency_ms'] ?? '0.0'}ms',
                                  style: const TextStyle(
                                    color: Color(0xFF10B981),
                                    fontSize: 10,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                              ],
                            ),
                          );
                        },
                      ),
                    ),
                  ],
                ),
              ),
            ],

            const SizedBox(height: 24),

            // Visualizations Panels Layout
            if (MediaQuery.of(context).size.width > 900)
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    flex: 4,
                    child: _buildChartContainer(
                      title: 'BEHAVIORAL RISK TIMELINE',
                      subtitle: 'Historical outliers confidence levels',
                      child: TelemetryLineChart(anomalies: provider.anomaliesList),
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    flex: 3,
                    child: _buildChartContainer(
                      title: 'THREAT ALLOCATIONS',
                      subtitle: 'Consolidated host risk ratings',
                      child: RiskDistributionChart(
                        distribution: provider.analyticsData.threatDistribution,
                      ),
                    ),
                  ),
                ],
              )
            else ...[
              _buildChartContainer(
                title: 'BEHAVIORAL RISK TIMELINE',
                subtitle: 'Historical outliers confidence levels',
                child: TelemetryLineChart(anomalies: provider.anomaliesList),
              ),
              const SizedBox(height: 16),
              _buildChartContainer(
                title: 'THREAT ALLOCATIONS',
                subtitle: 'Consolidated host risk ratings',
                child: RiskDistributionChart(
                  distribution: provider.analyticsData.threatDistribution,
                ),
              ),
            ],
            const SizedBox(height: 24),

            // Top Priority Active Alerts List
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                color: const Color(0xFF1E293B).withOpacity(0.5),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(
                  color: const Color(0xFF334155),
                  width: 1.0,
                ),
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
                          const Text(
                            'HIGH-PRIORITY ALERTS',
                            style: TextStyle(
                              color: Colors.white,
                              fontSize: 14,
                              fontWeight: FontWeight.bold,
                              letterSpacing: 0.5,
                            ),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'Require immediate inspection & firewall isolation',
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: const Color(0xFF64748B),
                            ),
                          ),
                        ],
                      ),
                      Icon(
                        Icons.notification_important_outlined,
                        color: priorityThreats.isNotEmpty 
                            ? const Color(0xFFEF4444) 
                            : const Color(0xFF64748B),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  if (priorityThreats.isEmpty)
                    Container(
                      height: 80,
                      alignment: Alignment.center,
                      child: Row(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          const Icon(Icons.check_circle_outline, color: Color(0xFF10B981), size: 20),
                          const SizedBox(width: 8),
                          Text(
                            'All threat parameters clean. No high priority alerts.',
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: const Color(0xFF94A3B8),
                            ),
                          ),
                        ],
                      ),
                    )
                  else
                    ListView.separated(
                      shrinkWrap: true,
                      physics: const NeverScrollableScrollPhysics(),
                      itemCount: priorityThreats.length,
                      separatorBuilder: (context, index) => const Divider(
                        color: Color(0xFF334155),
                        height: 24,
                      ),
                      itemBuilder: (context, index) {
                        final threat = priorityThreats[index];
                        return Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Row(
                              children: [
                                Container(
                                  padding: const EdgeInsets.all(8),
                                  decoration: BoxDecoration(
                                    color: const Color(0xFFEF4444).withOpacity(0.1),
                                    borderRadius: BorderRadius.circular(8),
                                  ),
                                  child: const Icon(
                                    Icons.gpp_bad_outlined,
                                    color: Color(0xFFEF4444),
                                    size: 18,
                                  ),
                                ),
                                const SizedBox(width: 12),
                                Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      threat.sourceIp,
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontWeight: FontWeight.bold,
                                        fontSize: 14,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      'Violated Rules: ${threat.ruleViolations.join(', ')}',
                                      style: const TextStyle(
                                        color: Color(0xFF64748B),
                                        fontSize: 11,
                                      ),
                                    ),
                                  ],
                                ),
                              ],
                            ),
                            Row(
                              children: [
                                Column(
                                  crossAxisAlignment: CrossAxisAlignment.end,
                                  children: [
                                    Text(
                                      'Threat Score: ${threat.threatScore.toStringAsFixed(1)}',
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontWeight: FontWeight.w700,
                                        fontSize: 12,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      'Confidence: ${(threat.authConfidence > threat.netConfidence ? threat.authConfidence : threat.netConfidence * 100).toStringAsFixed(0)}%',
                                      style: const TextStyle(
                                        color: Color(0xFF94A3B8),
                                        fontSize: 10,
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(width: 16),
                                ThreatBadge(riskTier: threat.riskTier),
                              ],
                            ),
                          ],
                        );
                      },
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildChartContainer({
    required String title,
    required String subtitle,
    required Widget child,
  }) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF1E293B).withOpacity(0.5),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: const Color(0xFF334155),
          width: 1.0,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: const TextStyle(
              color: Colors.white,
              fontSize: 13,
              fontWeight: FontWeight.bold,
              letterSpacing: 0.5,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            subtitle,
            style: const TextStyle(
              color: Color(0xFF64748B),
              fontSize: 11,
            ),
          ),
          const SizedBox(height: 20),
          child,
        ],
      ),
    );
  }
}
