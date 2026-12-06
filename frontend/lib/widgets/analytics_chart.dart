import 'package:flutter/material.dart';
import 'package:fl_chart/fl_chart.dart';
import '../models/anomaly_model.dart';

class RiskDistributionChart extends StatefulWidget {
  final Map<String, int> distribution;

  const RiskDistributionChart({
    super.key,
    required this.distribution,
  });

  @override
  State<RiskDistributionChart> createState() => _RiskDistributionChartState();
}

class _RiskDistributionChartState extends State<RiskDistributionChart> {
  int _touchedIndex = -1;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final total = widget.distribution.values.fold<int>(0, (sum, val) => sum + val);

    if (total == 0) {
      return Container(
        height: 200,
        alignment: Alignment.center,
        child: Text(
          'No Threat Data Available',
          style: theme.textTheme.bodyMedium?.copyWith(color: const Color(0xFF64748B)),
        ),
      );
    }

    return Column(
      children: [
        SizedBox(
          height: 220,
          child: PieChart(
            PieChartData(
              pieTouchData: PieTouchData(
                touchCallback: (FlTouchEvent event, pieTouchResponse) {
                  setState(() {
                    if (!event.isInterestedForInteractions ||
                        pieTouchResponse == null ||
                        pieTouchResponse.touchedSection == null) {
                      _touchedIndex = -1;
                      return;
                    }
                    _touchedIndex = pieTouchResponse.touchedSection!.touchedSectionIndex;
                  });
                },
              ),
              borderData: FlBorderData(show: false),
              sectionsSpace: 4,
              centerSpaceRadius: 55,
              sections: _buildSections(total),
            ),
          ),
        ),
        const SizedBox(height: 16),
        // Custom interactive legends
        Wrap(
          spacing: 12,
          runSpacing: 8,
          alignment: WrapAlignment.center,
          children: widget.distribution.entries.map((entry) {
            final tier = entry.key;
            final count = entry.value;
            final color = _getColorForTier(tier);
            final percent = total > 0 ? (count / total * 100).toStringAsFixed(0) : '0';

            return Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  width: 10,
                  height: 10,
                  decoration: BoxDecoration(
                    color: color,
                    shape: BoxShape.circle,
                    boxShadow: [
                      BoxShadow(
                        color: color.withOpacity(0.4),
                        blurRadius: 4,
                        spreadRadius: 1,
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 6),
                Text(
                  '$tier: $count ($percent%)',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: Colors.white70,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            );
          }).toList(),
        ),
      ],
    );
  }

  List<PieChartSectionData> _buildSections(int total) {
    final List<PieChartSectionData> sections = [];
    int index = 0;

    widget.distribution.forEach((tier, count) {
      final isTouched = index == _touchedIndex;
      final fontSize = isTouched ? 16.0 : 12.0;
      final radius = isTouched ? 65.0 : 55.0;
      final color = _getColorForTier(tier);
      final percentage = total > 0 ? (count / total * 100).toStringAsFixed(0) : '0';

      if (count > 0) {
        sections.add(
          PieChartSectionData(
            color: color,
            value: count.toDouble(),
            title: '$percentage%',
            radius: radius,
            titleStyle: TextStyle(
              fontSize: fontSize,
              fontWeight: FontWeight.bold,
              color: Colors.white,
              shadows: const [
                Shadow(
                  color: Colors.black45,
                  blurRadius: 4,
                  offset: Offset(1, 1),
                ),
              ],
            ),
          ),
        );
      }
      index++;
    });

    return sections;
  }

  Color _getColorForTier(String tier) {
    switch (tier.toLowerCase()) {
      case 'critical':
        return const Color(0xFFEF4444); // Neon Red
      case 'high':
        return const Color(0xFFF97316); // High Orange
      case 'medium':
        return const Color(0xFFEAB308); // Warning Yellow
      case 'low':
      default:
        return const Color(0xFF10B981); // Emerald Green
    }
  }
}

class TelemetryLineChart extends StatelessWidget {
  final List<AnomalyModel> anomalies;

  const TelemetryLineChart({
    super.key,
    required this.anomalies,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);

    if (anomalies.isEmpty) {
      return Container(
        height: 220,
        alignment: Alignment.center,
        child: Text(
          'No Anomaly Details Ingested Yet',
          style: theme.textTheme.bodyMedium?.copyWith(color: const Color(0xFF64748B)),
        ),
      );
    }

    // Limit to last 10 anomalies to avoid crowded display
    final displayedAnomalies = anomalies.length > 10 
        ? anomalies.sublist(anomalies.length - 10) 
        : anomalies;

    // Generate plots
    final List<FlSpot> authSpots = [];
    final List<FlSpot> netSpots = [];

    for (int i = 0; i < displayedAnomalies.length; i++) {
      final anomaly = displayedAnomalies[i];
      final val = anomaly.riskPercentage;
      if (anomaly.profileType == 'auth') {
        authSpots.add(FlSpot(i.toDouble(), val));
      } else {
        netSpots.add(FlSpot(i.toDouble(), val));
      }
    }

    return Column(
      children: [
        SizedBox(
          height: 220,
          child: LineChart(
            LineChartData(
              gridData: FlGridData(
                show: true,
                drawVerticalLine: true,
                horizontalInterval: 20,
                verticalInterval: 1,
                getDrawingHorizontalLine: (value) {
                  return FlLine(
                    color: const Color(0xFF334155).withOpacity(0.3),
                    strokeWidth: 1,
                  );
                },
                getDrawingVerticalLine: (value) {
                  return FlLine(
                    color: const Color(0xFF334155).withOpacity(0.3),
                    strokeWidth: 1,
                  );
                },
              ),
              titlesData: FlTitlesData(
                show: true,
                rightTitles: const AxisTitles(
                  sideTitles: SideTitles(showTitles: false),
                ),
                topTitles: const AxisTitles(
                  sideTitles: SideTitles(showTitles: false),
                ),
                bottomTitles: AxisTitles(
                  sideTitles: SideTitles(
                    showTitles: true,
                    reservedSize: 30,
                    interval: 1,
                    getTitlesWidget: (double value, TitleMeta meta) {
                      final int index = value.toInt();
                      if (index >= 0 && index < displayedAnomalies.length) {
                        final ip = displayedAnomalies[index].sourceIp;
                        final parts = ip.split('.');
                        final label = parts.length > 2 ? '..${parts.last}' : ip;
                        return SideTitleWidget(
                          meta: meta,
                          space: 8,
                          child: Text(
                            label,
                            style: const TextStyle(
                              color: Color(0xFF64748B),
                              fontSize: 9,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        );
                      }
                      return const SizedBox.shrink();
                    },
                  ),
                ),
                leftTitles: AxisTitles(
                  sideTitles: SideTitles(
                    showTitles: true,
                    interval: 20,
                    getTitlesWidget: (double value, TitleMeta meta) {
                      return Text(
                        '${value.toInt()}%',
                        style: const TextStyle(
                          color: Color(0xFF64748B),
                          fontSize: 9,
                          fontWeight: FontWeight.bold,
                        ),
                      );
                    },
                    reservedSize: 32,
                  ),
                ),
              ),
              borderData: FlBorderData(
                show: true,
                border: Border.all(color: const Color(0xFF334155), width: 1),
              ),
              minX: 0,
              maxX: (displayedAnomalies.isEmpty ? 0 : displayedAnomalies.length - 1).toDouble(),
              minY: 0,
              maxY: 100,
              lineBarsData: [
                if (authSpots.isNotEmpty)
                  LineChartBarData(
                    spots: authSpots,
                    isCurved: true,
                    gradient: const LinearGradient(
                      colors: [Color(0xFF3B82F6), Color(0xFF60A5FA)],
                    ),
                    barWidth: 3,
                    isStrokeCapRound: true,
                    dotData: const FlDotData(show: true),
                    belowBarData: BarAreaData(
                      show: true,
                      gradient: LinearGradient(
                        colors: [
                          const Color(0xFF3B82F6).withOpacity(0.2),
                          const Color(0xFF3B82F6).withOpacity(0.0),
                        ],
                        begin: Alignment.topCenter,
                        end: Alignment.bottomCenter,
                      ),
                    ),
                  ),
                if (netSpots.isNotEmpty)
                  LineChartBarData(
                    spots: netSpots,
                    isCurved: true,
                    gradient: const LinearGradient(
                      colors: [Color(0xFF8B5CF6), Color(0xFFA78BFA)],
                    ),
                    barWidth: 3,
                    isStrokeCapRound: true,
                    dotData: const FlDotData(show: true),
                    belowBarData: BarAreaData(
                      show: true,
                      gradient: LinearGradient(
                        colors: [
                          const Color(0xFF8B5CF6).withOpacity(0.2),
                          const Color(0xFF8B5CF6).withOpacity(0.0),
                        ],
                        begin: Alignment.topCenter,
                        end: Alignment.bottomCenter,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            if (authSpots.isNotEmpty) ...[
              _buildLegendDot(const Color(0xFF3B82F6), 'Auth Risk Confidence'),
              const SizedBox(width: 24),
            ],
            if (netSpots.isNotEmpty) ...[
              _buildLegendDot(const Color(0xFF8B5CF6), 'Network Risk Confidence'),
            ],
          ],
        ),
      ],
    );
  }

  Widget _buildLegendDot(Color color, String text) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 12,
          height: 3,
          decoration: BoxDecoration(
            color: color,
            borderRadius: BorderRadius.circular(2),
          ),
        ),
        const SizedBox(width: 6),
        Text(
          text,
          style: const TextStyle(
            color: Color(0xFF94A3B8),
            fontSize: 10,
            fontWeight: FontWeight.bold,
          ),
        ),
      ],
    );
  }
}
