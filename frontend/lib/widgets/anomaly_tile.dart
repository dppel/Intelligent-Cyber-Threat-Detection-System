import 'package:flutter/material.dart';
import '../models/anomaly_model.dart';

class AnomalyTile extends StatefulWidget {
  final AnomalyModel anomaly;

  const AnomalyTile({
    super.key,
    required this.anomaly,
  });

  @override
  State<AnomalyTile> createState() => _AnomalyTileState();
}

class _AnomalyTileState extends State<AnomalyTile> {
  bool _isExpanded = false;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isFlagged = widget.anomaly.isFlagged;
    
    // Aesthetic accent colors
    final statusColor = isFlagged 
        ? const Color(0xFFEF4444) // Neon Red
        : const Color(0xFF10B981); // Emerald Green

    final cardBorderColor = isFlagged
        ? statusColor.withOpacity(0.4)
        : const Color(0xFF334155);

    final cardBgColor = isFlagged
        ? const Color(0xFF1E293B).withOpacity(0.9)
        : const Color(0xFF0F172A).withOpacity(0.6);

    return AnimatedContainer(
      duration: const Duration(milliseconds: 250),
      margin: const EdgeInsets.only(bottom: 12),
      decoration: BoxDecoration(
        color: cardBgColor,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: cardBorderColor,
          width: isFlagged ? 1.5 : 1.0,
        ),
        boxShadow: [
          if (isFlagged)
            BoxShadow(
              color: statusColor.withOpacity(0.08),
              blurRadius: 10,
              spreadRadius: 1,
              offset: const Offset(0, 3),
            ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(12),
        child: Column(
          children: [
            InkWell(
              onTap: () {
                setState(() {
                  _isExpanded = !_isExpanded;
                });
              },
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
                child: Row(
                  children: [
                    // Avatar/Icon for profile type
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: (widget.anomaly.profileType == 'auth' 
                                ? const Color(0xFF3B82F6) 
                                : const Color(0xFF8B5CF6))
                            .withOpacity(0.12),
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Icon(
                        widget.anomaly.profileType == 'auth'
                            ? Icons.security_outlined
                            : Icons.lan_outlined,
                        color: widget.anomaly.profileType == 'auth'
                            ? const Color(0xFF3B82F6)
                            : const Color(0xFF8B5CF6),
                        size: 20,
                      ),
                    ),
                    const SizedBox(width: 14),
                    
                    // Core Details
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Text(
                                widget.anomaly.sourceIp,
                                style: theme.textTheme.titleMedium?.copyWith(
                                  color: Colors.white,
                                  fontWeight: FontWeight.bold,
                                  letterSpacing: 0.5,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                                decoration: BoxDecoration(
                                  color: const Color(0xFF1E293B),
                                  borderRadius: BorderRadius.circular(6),
                                ),
                                child: Text(
                                  widget.anomaly.profileType.toUpperCase(),
                                  style: TextStyle(
                                    color: widget.anomaly.profileType == 'auth'
                                        ? const Color(0xFF60A5FA)
                                        : const Color(0xFFA78BFA),
                                    fontSize: 9,
                                    fontWeight: FontWeight.w700,
                                    letterSpacing: 0.5,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'Events Analyzed: ${widget.anomaly.totalEvents}  •  Out-of-Hours Ratio: ${(widget.anomaly.outOfHoursRatio * 100).toStringAsFixed(1)}%',
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: const Color(0xFF94A3B8),
                            ),
                          ),
                        ],
                      ),
                    ),
                    
                    // Threat Level Badge
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: [
                        Container(
                          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                          decoration: BoxDecoration(
                            color: statusColor.withOpacity(0.12),
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(
                              color: statusColor.withOpacity(0.3),
                              width: 1.0,
                            ),
                          ),
                          child: Text(
                            isFlagged ? 'ANOMALOUS' : 'NORMAL',
                            style: TextStyle(
                              color: statusColor,
                              fontSize: 9,
                              fontWeight: FontWeight.bold,
                              letterSpacing: 0.5,
                            ),
                          ),
                        ),
                        if (isFlagged) ...[
                          const SizedBox(height: 4),
                          Text(
                            'Confidence: ${widget.anomaly.riskPercentage.toStringAsFixed(1)}%',
                            style: TextStyle(
                              color: statusColor.withOpacity(0.8),
                              fontSize: 10,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(width: 8),
                    Icon(
                      _isExpanded ? Icons.expand_less : Icons.expand_more,
                      color: const Color(0xFF64748B),
                    ),
                  ],
                ),
              ),
            ),
            
            // Expandable details drawer
            if (_isExpanded) ...[
              const Divider(color: Color(0xFF334155), height: 1),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(16),
                color: const Color(0xFF0F172A).withOpacity(0.4),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'BEHAVIORAL FEATURE METRICS',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: const Color(0xFF64748B),
                        fontWeight: FontWeight.w700,
                        letterSpacing: 1.0,
                      ),
                    ),
                    const SizedBox(height: 12),
                    if (widget.anomaly.profileType == 'auth')
                      _buildAuthDetails(context)
                    else
                      _buildNetworkDetails(context),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildAuthDetails(BuildContext context) {
    final metrics = widget.anomaly.metrics;
    final failedLogins = metrics['failed_logins'] ?? 0;
    final failedLoginRatio = metrics['failed_login_ratio'] ?? 0.0;
    final uniqueUsers = metrics['unique_users_targeted'] ?? 0;

    return Wrap(
      spacing: 12,
      runSpacing: 12,
      children: [
        _buildMetricItem('Failed Logins', '$failedLogins', Colors.redAccent),
        _buildMetricItem('Failed Login Ratio', '${(failedLoginRatio * 100).toStringAsFixed(1)}%', Colors.orangeAccent),
        _buildMetricItem('Users Targeted', '$uniqueUsers', Colors.blueAccent),
      ],
    );
  }

  Widget _buildNetworkDetails(BuildContext context) {
    final metrics = widget.anomaly.metrics;
    final totalFlows = metrics['total_flows'] ?? 0;
    final uniquePorts = metrics['unique_ports_contacted'] ?? 0;
    final scannedRatio = metrics['scanned_ports_ratio'] ?? 0.0;
    
    final int bytesSent = metrics['total_bytes_sent'] ?? 0;
    final int bytesRecv = metrics['total_bytes_received'] ?? 0;
    final double bytesPerFlow = (metrics['bytes_sent_per_flow_avg'] ?? 0.0).toDouble();

    String formattedBytes(int bytes) {
      if (bytes < 1024) return '$bytes B';
      if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
      return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
    }

    return Wrap(
      spacing: 12,
      runSpacing: 12,
      children: [
        _buildMetricItem('Total Flows', '$totalFlows', Colors.purpleAccent),
        _buildMetricItem('Bytes Sent', formattedBytes(bytesSent), const Color(0xFF10B981)),
        _buildMetricItem('Bytes Received', formattedBytes(bytesRecv), Colors.tealAccent),
        _buildMetricItem('Avg Flow Volume', formattedBytes(bytesPerFlow.round()), Colors.blueAccent),
        _buildMetricItem('Unique Ports', '$uniquePorts', Colors.indigoAccent),
        _buildMetricItem('Port Scan Ratio', '${(scannedRatio * 100).toStringAsFixed(1)}%', Colors.pinkAccent),
      ],
    );
  }

  Widget _buildMetricItem(String label, String value, Color accent) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      constraints: const BoxConstraints(minWidth: 120),
      decoration: BoxDecoration(
        color: const Color(0xFF1E293B).withOpacity(0.5),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(
          color: const Color(0xFF334155),
          width: 1.0,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            label,
            style: const TextStyle(
              color: Color(0xFF94A3B8),
              fontSize: 10,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            value,
            style: TextStyle(
              color: accent,
              fontSize: 14,
              fontWeight: FontWeight.bold,
            ),
          ),
        ],
      ),
    );
  }
}
