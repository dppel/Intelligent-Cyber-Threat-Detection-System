import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/analytics_provider.dart';
import '../models/threat_model.dart';
import '../widgets/threat_badge.dart';

class ThreatsScreen extends StatefulWidget {
  const ThreatsScreen({super.key});

  @override
  State<ThreatsScreen> createState() => _ThreatsScreenState();
}

class _ThreatsScreenState extends State<ThreatsScreen> {
  String _selectedFilter = 'All';
  ThreatModel? _selectedThreat;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final provider = Provider.of<AnalyticsProvider>(context);
    
    // Filters array
    final filters = ['All', 'Critical', 'High', 'Medium', 'Low'];

    // Dynamic filtering on cached threats list
    final filteredThreats = provider.threatsList.where((t) {
      if (_selectedFilter == 'All') return true;
      return t.riskTier.toLowerCase() == _selectedFilter.toLowerCase();
    }).toList();

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Left Column: Threats List & Filters
          Expanded(
            flex: 4,
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  // Title Block
                  Text(
                    'PRIORITIZED HOSTS',
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: const Color(0xFFEF4444),
                      fontWeight: FontWeight.bold,
                      letterSpacing: 1.5,
                      ),
                    ),
                  const SizedBox(height: 4),
                  Text(
                    'Dynamic Threat Rankings',
                    style: theme.textTheme.headlineSmall?.copyWith(
                      color: Colors.white,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 20),

                  // Filter Segments Bar
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(
                      children: filters.map((filter) {
                        final isSelected = _selectedFilter == filter;
                        
                        Color chipAccent;
                        switch (filter.toLowerCase()) {
                          case 'critical':
                            chipAccent = const Color(0xFFEF4444);
                            break;
                          case 'high':
                            chipAccent = const Color(0xFFF97316);
                            break;
                          case 'medium':
                            chipAccent = const Color(0xFFEAB308);
                            break;
                          case 'low':
                            chipAccent = const Color(0xFF10B981);
                            break;
                          default:
                            chipAccent = const Color(0xFF3B82F6);
                        }

                        return Padding(
                          padding: const EdgeInsets.only(right: 8),
                          child: ChoiceChip(
                            label: Text(filter.toUpperCase()),
                            selected: isSelected,
                            onSelected: (val) {
                              if (val) {
                                setState(() {
                                  _selectedFilter = filter;
                                  // Clear selected threat if it's no longer in the list
                                  _selectedThreat = null;
                                });
                              }
                            },
                            selectedColor: chipAccent.withOpacity(0.18),
                            backgroundColor: const Color(0xFF1E293B),
                            surfaceTintColor: Colors.transparent,
                            side: BorderSide(
                              color: isSelected ? chipAccent : const Color(0xFF334155),
                              width: 1.2,
                            ),
                            labelStyle: TextStyle(
                              color: isSelected ? chipAccent : const Color(0xFF94A3B8),
                              fontSize: 10,
                              fontWeight: FontWeight.bold,
                              letterSpacing: 0.5,
                            ),
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                  const SizedBox(height: 20),

                  // Threats List
                  if (filteredThreats.isEmpty)
                    Container(
                      height: 200,
                      alignment: Alignment.center,
                      decoration: BoxDecoration(
                        color: const Color(0xFF1E293B).withOpacity(0.3),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: const Color(0xFF334155)),
                      ),
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          const Icon(Icons.shield_outlined, color: Color(0xFF64748B), size: 36),
                          const SizedBox(height: 12),
                          Text(
                            'No prioritized threat records in "$_selectedFilter"',
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: const Color(0xFF64748B),
                            ),
                          ),
                        ],
                      ),
                    )
                  else
                    ListView.builder(
                      shrinkWrap: true,
                      physics: const NeverScrollableScrollPhysics(),
                      itemCount: filteredThreats.length,
                      itemBuilder: (context, index) {
                        final threat = filteredThreats[index];
                        final isSelected = _selectedThreat?.sourceIp == threat.sourceIp;
                        final isHighRisk = threat.riskTier.toLowerCase() == 'critical' || threat.riskTier.toLowerCase() == 'high';
                        final isQuarantined = provider.quarantinedIps.contains(threat.sourceIp);
                        
                        return Container(
                          margin: const EdgeInsets.only(bottom: 10),
                          decoration: BoxDecoration(
                            color: isSelected 
                                ? const Color(0xFF1E293B).withOpacity(0.9) 
                                : const Color(0xFF0F172A).withOpacity(0.5),
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: isSelected 
                                  ? const Color(0xFF3B82F6).withOpacity(0.8) 
                                  : (isHighRisk 
                                      ? const Color(0xFFEF4444).withOpacity(0.6) 
                                      : const Color(0xFF334155)),
                              width: isSelected ? 1.5 : (isHighRisk ? 1.2 : 1.0),
                            ),
                            boxShadow: isHighRisk 
                                ? [
                                    BoxShadow(
                                      color: const Color(0xFFEF4444).withOpacity(0.12),
                                      blurRadius: 8,
                                      spreadRadius: 1,
                                    )
                                  ]
                                : null,
                          ),
                          child: ListTile(
                            contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                            onTap: () {
                              setState(() {
                                _selectedThreat = threat;
                              });
                            },
                            leading: Container(
                              padding: const EdgeInsets.all(8),
                              decoration: BoxDecoration(
                                color: (threat.threatScore > 50 
                                        ? const Color(0xFFEF4444) 
                                        : const Color(0xFF10B981))
                                    .withOpacity(0.12),
                                borderRadius: BorderRadius.circular(8),
                              ),
                              child: Icon(
                                threat.threatScore > 50
                                    ? Icons.gpp_bad_outlined
                                    : Icons.gpp_good_outlined,
                                color: threat.threatScore > 50
                                    ? const Color(0xFFEF4444)
                                    : const Color(0xFF10B981),
                                size: 20,
                              ),
                            ),
                            title: Row(
                              children: [
                                Text(
                                  threat.sourceIp,
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontWeight: FontWeight.bold,
                                    fontSize: 15,
                                  ),
                                ),
                                if (isQuarantined) ...[
                                  const SizedBox(width: 8),
                                  Container(
                                    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                    decoration: BoxDecoration(
                                      color: const Color(0xFFEF4444).withOpacity(0.2),
                                      borderRadius: BorderRadius.circular(4),
                                      border: Border.all(color: const Color(0xFFEF4444), width: 0.8),
                                    ),
                                    child: const Row(
                                      children: [
                                        Icon(Icons.lock, size: 10, color: Color(0xFFEF4444)),
                                        SizedBox(width: 4),
                                        Text('QUARANTINED', style: TextStyle(color: Color(0xFFEF4444), fontSize: 8, fontWeight: FontWeight.bold)),
                                      ],
                                    ),
                                  ),
                                ],
                              ],
                            ),
                            subtitle: Padding(
                              padding: const EdgeInsets.only(top: 4),
                              child: Text(
                                'Violations: ${threat.ruleViolations.length} triggers',
                                style: const TextStyle(color: Color(0xFF64748B), fontSize: 12),
                              ),
                            ),
                            trailing: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Text(
                                  'Score: ${threat.threatScore.toStringAsFixed(1)}',
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontWeight: FontWeight.bold,
                                    fontSize: 13,
                                  ),
                                ),
                                const SizedBox(width: 12),
                                ThreatBadge(riskTier: threat.riskTier),
                              ],
                            ),
                          ),
                        );
                      },
                    ),
                ],
              ),
            ),
          ),
          
          // Right Column: Threat Diagnostics Deep-Dive
          if (MediaQuery.of(context).size.width > 900)
            Expanded(
              flex: 3,
              child: _buildDeepDivePanel(context),
            ),
        ],
      ),
      // Floating button for mobile users to trigger deep dive diagnostics modal
      floatingActionButton: (MediaQuery.of(context).size.width <= 900 && _selectedThreat != null)
          ? FloatingActionButton.extended(
              onPressed: () {
                showModalBottomSheet(
                  context: context,
                  backgroundColor: const Color(0xFF0F172A),
                  shape: const RoundedRectangleBorder(
                    borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
                  ),
                  builder: (context) => _buildDeepDivePanel(context, inModal: true),
                );
              },
              backgroundColor: const Color(0xFFEF4444),
              icon: const Icon(Icons.analytics_outlined),
              label: const Text('VIEW DIAGNOSTICS'),
            )
          : null,
    );
  }

  Widget _buildDeepDivePanel(BuildContext context, {bool inModal = false}) {
    final theme = Theme.of(context);
    final provider = Provider.of<AnalyticsProvider>(context);

    if (_selectedThreat == null) {
      return Container(
        margin: const EdgeInsets.all(20),
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: const Color(0xFF1E293B).withOpacity(0.3),
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: const Color(0xFF334155)),
        ),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            const Icon(Icons.troubleshoot_outlined, color: Color(0xFF64748B), size: 40),
            const SizedBox(height: 12),
            Text(
              'Select an IP address from left\nranking list to initiate diagnostics',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: const Color(0xFF64748B),
              ),
            ),
          ],
        ),
      );
    }

    final threat = _selectedThreat!;
    final isQuarantined = provider.quarantinedIps.contains(threat.sourceIp);

    return Container(
      margin: inModal ? EdgeInsets.zero : const EdgeInsets.all(20),
      padding: const EdgeInsets.all(20),
      height: double.infinity,
      decoration: BoxDecoration(
        color: const Color(0xFF1E293B).withOpacity(inModal ? 1.0 : 0.5),
        borderRadius: inModal ? const BorderRadius.vertical(top: Radius.circular(20)) : BorderRadius.circular(16),
        border: inModal ? null : Border.all(color: const Color(0xFF334155)),
      ),
      child: SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Panel Header
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                const Text(
                  'HOST DIAGNOSTICS DEEP-DIVE',
                  style: TextStyle(
                    color: Color(0xFF94A3B8),
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                    letterSpacing: 1.0,
                  ),
                ),
                if (inModal)
                  IconButton(
                    icon: const Icon(Icons.close, color: Color(0xFF64748B)),
                    onPressed: () => Navigator.of(context).pop(),
                  ),
              ],
            ),
            const SizedBox(height: 16),
            
            // Core Identity
            Text(
              threat.sourceIp,
              style: const TextStyle(
                color: Colors.white,
                fontWeight: FontWeight.w800,
                fontSize: 22,
                letterSpacing: 0.5,
              ),
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                ThreatBadge(riskTier: threat.riskTier),
                const SizedBox(width: 12),
                Text(
                  'Threat Score: ${threat.threatScore.toStringAsFixed(1)}',
                  style: const TextStyle(
                    color: Colors.white70,
                    fontWeight: FontWeight.bold,
                    fontSize: 13,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 20),
            
            const Divider(color: Color(0xFF334155), height: 1),
            const SizedBox(height: 16),

            // Confidence gauges
            const Text(
              'ML CONFIDENCE GAUGES',
              style: TextStyle(
                color: Color(0xFF64748B),
                fontSize: 10,
                fontWeight: FontWeight.bold,
                letterSpacing: 0.5,
              ),
            ),
            const SizedBox(height: 12),
            _buildGaugeItem('Authentication Outlier Confidence', threat.authConfidence),
            const SizedBox(height: 12),
            _buildGaugeItem('Network Outlier Confidence', threat.netConfidence),
            const SizedBox(height: 20),

            const Divider(color: Color(0xFF334155), height: 1),
            const SizedBox(height: 16),

            // Triggered signatures
            const Text(
              'TRIGGERED SECURITY SIGNATURES',
              style: TextStyle(
                color: Color(0xFF64748B),
                fontSize: 10,
                fontWeight: FontWeight.bold,
                letterSpacing: 0.5,
              ),
            ),
            const SizedBox(height: 12),
            if (threat.ruleViolations.isEmpty)
              const Text(
                'No heuristic signature rules violated.',
                style: TextStyle(color: Color(0xFF94A3B8), fontSize: 13),
              )
            else
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: threat.ruleViolations.map((violation) {
                  return Container(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                    decoration: BoxDecoration(
                      color: const Color(0xFFEF4444).withOpacity(0.08),
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(
                        color: const Color(0xFFEF4444).withOpacity(0.3),
                        width: 1,
                      ),
                    ),
                    child: Text(
                      violation.toUpperCase(),
                      style: const TextStyle(
                        color: Color(0xFFFCA5A5),
                        fontSize: 11,
                        fontWeight: FontWeight.bold,
                        letterSpacing: 0.2,
                      ),
                    ),
                  );
                }).toList(),
              ),
            const SizedBox(height: 24),

            const Divider(color: Color(0xFF334155), height: 1),
            const SizedBox(height: 16),

            // SOC Threat Mitigations
            const Text(
              'SOC MITIGATION PROTOCOLS',
              style: TextStyle(
                color: Color(0xFF64748B),
                fontSize: 10,
                fontWeight: FontWeight.bold,
                letterSpacing: 0.5,
              ),
            ),
            const SizedBox(height: 12),
            isQuarantined
                ? _buildActiveReleaseButton(context, provider, threat.sourceIp)
                : _buildActiveQuarantineButton(context, provider, threat.sourceIp),
            const SizedBox(height: 10),
            _buildMitigationButton(
              context,
              label: 'WHITE-LIST TEMPORARILY',
              icon: Icons.verified_user_outlined,
              accentColor: const Color(0xFF10B981),
              dialogText: 'Host ${threat.sourceIp} white-listed in heuristic overrides list.',
            ),
            const SizedBox(height: 10),
            _buildMitigationButton(
              context,
              label: 'EXPORT DIAGNOSTIC PACK',
              icon: Icons.download_outlined,
              accentColor: const Color(0xFF3B82F6),
              dialogText: 'JSON payload structured. Diagnostic pack exported for ${threat.sourceIp}.',
            ),
            const SizedBox(height: 16),
            if (threat.lastUpdated != null)
              Center(
                child: Text(
                  'Incident Sync: ${threat.lastUpdated}',
                  style: const TextStyle(color: Color(0xFF475569), fontSize: 10),
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildGaugeItem(String title, double val) {
    final percentVal = val * 100;
    final color = percentVal > 70 
        ? const Color(0xFFEF4444) 
        : (percentVal > 40 ? const Color(0xFFF97316) : const Color(0xFF10B981));

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              title,
              style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 11, fontWeight: FontWeight.w500),
            ),
            Text(
              '${percentVal.toStringAsFixed(1)}%',
              style: TextStyle(color: color, fontSize: 12, fontWeight: FontWeight.bold),
            ),
          ],
        ),
        const SizedBox(height: 6),
        ClipRRect(
          borderRadius: BorderRadius.circular(4),
          child: LinearProgressIndicator(
            value: val,
            minHeight: 6,
            color: color,
            backgroundColor: const Color(0xFF1E293B),
          ),
        ),
      ],
    );
  }

  Widget _buildMitigationButton(
    BuildContext context, {
    required String label,
    required IconData icon,
    required Color accentColor,
    required String dialogText,
  }) {
    return SizedBox(
      width: double.infinity,
      child: OutlinedButton.icon(
        onPressed: () {
          showDialog(
            context: context,
            builder: (context) {
              return AlertDialog(
                backgroundColor: const Color(0xFF0F172A),
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
                title: Row(
                  children: [
                    Icon(icon, color: accentColor),
                    const SizedBox(width: 10),
                    const Text('Protocol Executed', style: TextStyle(color: Colors.white)),
                  ],
                ),
                content: Text(dialogText, style: const TextStyle(color: Color(0xFF94A3B8))),
                actions: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: const Text('OK', style: TextStyle(color: Color(0xFF3B82F6))),
                  ),
                ],
              );
            },
          );
        },
        icon: Icon(icon, size: 16, color: accentColor),
        label: Text(label),
        style: OutlinedButton.styleFrom(
          foregroundColor: Colors.white,
          side: BorderSide(color: accentColor.withOpacity(0.5)),
          padding: const EdgeInsets.symmetric(vertical: 12),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
          ),
        ),
      ),
    );
  }

  Widget _buildActiveQuarantineButton(
    BuildContext context,
    AnalyticsProvider provider,
    String ip,
  ) {
    return SizedBox(
      width: double.infinity,
      child: OutlinedButton.icon(
        onPressed: () {
          final reasonController = TextEditingController(text: 'Operator manual containment action.');
          showDialog(
            context: context,
            builder: (context) {
              return AlertDialog(
                backgroundColor: const Color(0xFF0F172A),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16),
                  side: const BorderSide(color: Color(0xFFEF4444), width: 1),
                ),
                title: const Row(
                  children: [
                    Icon(Icons.gpp_bad_outlined, color: Color(0xFFEF4444)),
                    SizedBox(width: 10),
                    Text('Quarantine Host IP', style: TextStyle(color: Colors.white)),
                  ],
                ),
                content: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Are you sure you want to quarantine $ip? All future traffic from this host will be immediately blocked at the gateway firewall.',
                      style: const TextStyle(color: Color(0xFF94A3B8)),
                    ),
                    const SizedBox(height: 16),
                    const Text('Justification Reason:', style: TextStyle(color: Color(0xFF64748B), fontSize: 12, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 8),
                    TextField(
                      controller: reasonController,
                      style: const TextStyle(color: Colors.white),
                      decoration: InputDecoration(
                        fillColor: const Color(0xFF1E293B),
                        filled: true,
                        hintText: 'Enter justification...',
                        hintStyle: const TextStyle(color: Color(0xFF475569)),
                        enabledBorder: OutlineInputBorder(
                          borderSide: const BorderSide(color: Color(0xFF334155)),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        focusedBorder: OutlineInputBorder(
                          borderSide: const BorderSide(color: Color(0xFFEF4444)),
                          borderRadius: BorderRadius.circular(8),
                        ),
                      ),
                    ),
                  ],
                ),
                actions: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: const Text('CANCEL', style: TextStyle(color: Color(0xFF64748B))),
                  ),
                  ElevatedButton(
                    style: ElevatedButton.styleFrom(
                      backgroundColor: const Color(0xFFEF4444),
                      foregroundColor: Colors.white,
                    ),
                    onPressed: () async {
                      Navigator.of(context).pop();
                      try {
                        await provider.quarantineHost(ip, reasonController.text);
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              backgroundColor: const Color(0xFF0F172A),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(8),
                                side: const BorderSide(color: Color(0xFFEF4444), width: 1),
                              ),
                              content: Row(
                                children: [
                                  const Icon(Icons.check_circle, color: Color(0xFFEF4444)),
                                  const SizedBox(width: 10),
                                  Text('Successfully quarantined $ip', style: const TextStyle(color: Colors.white)),
                                ],
                              ),
                            ),
                          );
                        }
                      } catch (e) {
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              backgroundColor: const Color(0xFF7F1D1D),
                              content: Text('Failed to quarantine host: $e'),
                            ),
                          );
                        }
                      }
                    },
                    child: const Text('CONFIRM BLOCK'),
                  ),
                ],
              );
            },
          );
        },
        icon: const Icon(Icons.gpp_bad_outlined, size: 16, color: Color(0xFFEF4444)),
        label: const Text('QUARANTINE / ISOLATE HOST'),
        style: OutlinedButton.styleFrom(
          foregroundColor: Colors.white,
          side: const BorderSide(color: Color(0xFFEF4444)),
          padding: const EdgeInsets.symmetric(vertical: 12),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
          ),
        ),
      ),
    );
  }

  Widget _buildActiveReleaseButton(
    BuildContext context,
    AnalyticsProvider provider,
    String ip,
  ) {
    return SizedBox(
      width: double.infinity,
      child: OutlinedButton.icon(
        onPressed: () {
          showDialog(
            context: context,
            builder: (context) {
              return AlertDialog(
                backgroundColor: const Color(0xFF0F172A),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16),
                  side: const BorderSide(color: Color(0xFF10B981), width: 1),
                ),
                title: const Row(
                  children: [
                    Icon(Icons.verified_user_outlined, color: Color(0xFF10B981)),
                    SizedBox(width: 10),
                    Text('Release Host from Firewall', style: TextStyle(color: Colors.white)),
                  ],
                ),
                content: Text(
                  'Are you sure you want to release host $ip from the dynamic firewall? Its traffic permissions will be fully restored.',
                  style: const TextStyle(color: Color(0xFF94A3B8)),
                ),
                actions: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: const Text('CANCEL', style: TextStyle(color: Color(0xFF64748B))),
                  ),
                  ElevatedButton(
                    style: ElevatedButton.styleFrom(
                      backgroundColor: const Color(0xFF10B981),
                      foregroundColor: Colors.white,
                    ),
                    onPressed: () async {
                      Navigator.of(context).pop();
                      try {
                        await provider.releaseHost(ip);
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              backgroundColor: const Color(0xFF0F172A),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(8),
                                side: const BorderSide(color: Color(0xFF10B981), width: 1),
                              ),
                              content: Row(
                                children: [
                                  const Icon(Icons.check_circle, color: Color(0xFF10B981)),
                                  const SizedBox(width: 10),
                                  Text('Successfully released $ip from quarantine', style: const TextStyle(color: Colors.white)),
                                ],
                              ),
                            ),
                          );
                        }
                      } catch (e) {
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              backgroundColor: const Color(0xFF064E3B),
                              content: Text('Failed to release host: $e'),
                            ),
                          );
                        }
                      }
                    },
                    child: const Text('CONFIRM RELEASE'),
                  ),
                ],
              );
            },
          );
        },
        icon: const Icon(Icons.verified_user_outlined, size: 16, color: Color(0xFF10B981)),
        label: const Text('RELEASE HOST FROM FIREWALL'),
        style: OutlinedButton.styleFrom(
          foregroundColor: Colors.white,
          side: const BorderSide(color: Color(0xFF10B981)),
          padding: const EdgeInsets.symmetric(vertical: 12),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
          ),
        ),
      ),
    );
  }
}
