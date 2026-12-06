import 'dart:math';
import 'package:flutter/material.dart';
import '../services/intelligence_v2_service.dart';

class StrategicRiskWidget extends StatefulWidget {
  const StrategicRiskWidget({super.key});

  @override
  State<StrategicRiskWidget> createState() => _StrategicRiskWidgetState();
}

class _StrategicRiskWidgetState extends State<StrategicRiskWidget> with SingleTickerProviderStateMixin {
  late AnimationController _animController;
  late Animation<double> _gaugeAnimation;
  bool _isLoading = true;
  String _errorMessage = '';
  Map<String, dynamic> _riskSummary = {};
  List<dynamic> _forecasting = [];

  @override
  void initState() {
    super.initState();
    _animController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1500),
    );
    _gaugeAnimation = Tween<double>(begin: 0.0, end: 1.0).animate(
      CurvedAnimation(parent: _animController, curve: Curves.easeOutBack),
    );
    _loadStrategicRiskData();
  }

  @override
  void dispose() {
    _animController.dispose();
    super.dispose();
  }

  Future<void> _loadStrategicRiskData() async {
    try {
      final summary = await IntelligenceV2Service.fetchStrategicRiskSummary();
      final forecast = await IntelligenceV2Service.fetchStrategicForecasting();
      if (mounted) {
        setState(() {
          _riskSummary = summary;
          _forecasting = forecast;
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
      return const Card(
        color: Color(0xFF1E293B),
        child: SizedBox(
          height: 320,
          child: Center(
            child: CircularProgressIndicator(
              color: Colors.cyanAccent,
            ),
          ),
        ),
      );
    }

    if (_errorMessage.isNotEmpty) {
      return Card(
        color: const Color(0xFF1E293B),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: Colors.redAccent, width: 1.5),
        ),
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.error_outline, color: Colors.redAccent, size: 40),
              const SizedBox(height: 12),
              Text(
                'Failed to load strategic risk telemetry',
                style: TextStyle(color: Colors.grey[200], fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 8),
              Text(
                _errorMessage,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.grey, fontSize: 12),
              ),
            ],
          ),
        ),
      );
    }

    final double riskIndex = (_riskSummary['organization_risk_index'] as num?)?.toDouble() ?? 0.0;
    final String statusLevel = _riskSummary['threat_status_level'] ?? 'Normal';
    final String summaryText = _riskSummary['executive_summary'] ?? '';
    final indicators = _riskSummary['strategic_threat_indicators'] as List<dynamic>? ?? [];

    Color riskColor;
    if (riskIndex >= 75.0) {
      riskColor = const Color(0xFFFF2E93); // Pink/magenta warning
    } else if (riskIndex >= 45.0) {
      riskColor = const Color(0xFFFF8A00); // Orange caution
    } else {
      riskColor = const Color(0xFF00F5D4); // Neon Cyan stable
    }

    return Container(
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A).withOpacity(0.9),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: Colors.cyanAccent.withOpacity(0.15), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: Colors.cyanAccent.withOpacity(0.03),
            blurRadius: 16,
            spreadRadius: 2,
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(18),
        child: Material(
          color: Colors.transparent,
          child: Padding(
            padding: const EdgeInsets.all(22),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                // Cyberpunk Header block
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Row(
                      children: [
                        Container(
                          width: 8,
                          height: 24,
                          color: riskColor,
                        ),
                        const SizedBox(width: 12),
                        const Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'ORG-WIDE STRATEGIC RISK INDEX',
                              style: TextStyle(
                                color: Colors.white,
                                fontWeight: FontWeight.bold,
                                fontSize: 15,
                                letterSpacing: 1.2,
                              ),
                            ),
                            Text(
                              'EXECUTIVE PREDICTIVE INSIGHTS LAYER',
                              style: TextStyle(
                                color: Colors.cyanAccent,
                                fontSize: 9,
                                fontWeight: FontWeight.bold,
                                letterSpacing: 1.5,
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                    IconButton(
                      icon: const Icon(Icons.refresh, color: Colors.cyanAccent, size: 20),
                      onPressed: () {
                        setState(() => _isLoading = true);
                        _loadStrategicRiskData();
                      },
                    ),
                  ],
                ),
                const SizedBox(height: 24),
                // Core Gauge and Metrics Row
                Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: [
                    // Dynamic Gauge widget
                    AnimatedBuilder(
                      animation: _gaugeAnimation,
                      builder: (context, child) {
                        return CustomPaint(
                          size: const Size(130, 130),
                          painter: CyberRadialGaugePainter(
                            value: riskIndex,
                            animationProgress: _gaugeAnimation.value,
                            color: riskColor,
                          ),
                        );
                      },
                    ),
                    const SizedBox(width: 24),
                    // High-level metrics block
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                            decoration: BoxDecoration(
                              color: riskColor.withOpacity(0.08),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: riskColor.withOpacity(0.3), width: 1.2),
                            ),
                            child: Text(
                              statusLevel.toUpperCase(),
                              style: TextStyle(
                                color: riskColor,
                                fontSize: 11,
                                fontWeight: FontWeight.bold,
                                letterSpacing: 0.8,
                              ),
                            ),
                          ),
                          const SizedBox(height: 12),
                          Text(
                            summaryText,
                            style: const TextStyle(
                              color: Color(0xFF94A3B8),
                              fontSize: 12.5,
                              height: 1.45,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 24),
                const Divider(color: Color(0xFF334155), thickness: 1),
                const SizedBox(height: 16),
                // 7-Day Forecasting Timeline Custom painter
                const Text(
                  '7-DAY THREAT PROJECTION FORECAST',
                  style: TextStyle(
                    color: Color(0xFF64748B),
                    fontWeight: FontWeight.bold,
                    fontSize: 10,
                    letterSpacing: 1.0,
                  ),
                ),
                const SizedBox(height: 14),
                SizedBox(
                  height: 90,
                  child: CustomPaint(
                    size: const Size(double.infinity, 90),
                    painter: ForecastChartPainter(forecasting: _forecasting, lineColor: riskColor),
                  ),
                ),
                const SizedBox(height: 24),
                // Strategic threat indicators
                if (indicators.isNotEmpty) ...[
                  const Text(
                    'SECURITY ANOMALIES & STRATEGIC RECOMMENDATIONS',
                    style: TextStyle(
                      color: Color(0xFF64748B),
                      fontWeight: FontWeight.bold,
                      fontSize: 10,
                      letterSpacing: 1.0,
                    ),
                  ),
                  const SizedBox(height: 12),
                  ...indicators.map((ind) {
                    final String impact = ind['impact'] ?? 'Medium Priority';
                    Color impactColor = Colors.orangeAccent;
                    if (impact.toLowerCase().contains('high')) {
                      impactColor = const Color(0xFFFF2E93);
                    } else if (impact.toLowerCase().contains('low')) {
                      impactColor = const Color(0xFF00F5D4);
                    }
                    return Container(
                      margin: const EdgeInsets.only(bottom: 10),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: const Color(0xFF1E293B).withOpacity(0.5),
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: const Color(0xFF334155), width: 1.0),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Icon(Icons.gpp_maybe, color: impactColor, size: 18),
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
                                        ind['indicator'] ?? '',
                                        style: const TextStyle(
                                          color: Colors.white,
                                          fontWeight: FontWeight.bold,
                                          fontSize: 12.5,
                                        ),
                                      ),
                                    ),
                                    Text(
                                      impact.toUpperCase(),
                                      style: TextStyle(
                                        color: impactColor,
                                        fontWeight: FontWeight.bold,
                                        fontSize: 9,
                                        letterSpacing: 0.5,
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  ind['remediation'] ?? '',
                                  style: const TextStyle(
                                    color: Color(0xFF94A3B8),
                                    fontSize: 11.5,
                                    height: 1.35,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    );
                  }),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class CyberRadialGaugePainter extends CustomPainter {
  final double value;
  final double animationProgress;
  final Color color;

  CyberRadialGaugePainter({
    required this.value,
    required this.animationProgress,
    required this.color,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = min(size.width / 2, size.height / 2) - 8;

    final basePaint = Paint()
      ..color = const Color(0xFF1E293B)
      ..strokeWidth = 8
      ..style = PaintingStyle.stroke;

    final progressPaint = Paint()
      ..color = color
      ..strokeWidth = 8
      ..strokeCap = StrokeCap.round
      ..style = PaintingStyle.stroke;

    final glowPaint = Paint()
      ..color = color.withOpacity(0.25)
      ..strokeWidth = 14
      ..strokeCap = StrokeCap.round
      ..style = PaintingStyle.stroke;

    // Draw background track
    canvas.drawCircle(center, radius, basePaint);

    // Draw progress arc
    final sweepAngle = (value / 100) * 2 * pi * animationProgress;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      -pi / 2,
      sweepAngle,
      false,
      glowPaint,
    );
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      -pi / 2,
      sweepAngle,
      false,
      progressPaint,
    );

    // Draw center indicator
    final textPainter = TextPainter(
      textDirection: TextDirection.ltr,
    );

    // Dynamic risk percentage text
    final currentVal = (value * animationProgress).toStringAsFixed(1);
    textPainter.text = TextSpan(
      children: [
        TextSpan(
          text: '$currentVal\n',
          style: const TextStyle(
            color: Colors.white,
            fontWeight: FontWeight.w900,
            fontSize: 22,
            height: 1.1,
            letterSpacing: -0.5,
          ),
        ),
        const TextSpan(
          text: 'RISK INDEX',
          style: TextStyle(
            color: Color(0xFF64748B),
            fontWeight: FontWeight.bold,
            fontSize: 8,
            letterSpacing: 1.0,
          ),
        ),
      ],
    );

    textPainter.layout();
    textPainter.paint(
      canvas,
      Offset(center.dx - textPainter.width / 2, center.dy - textPainter.height / 2),
    );
  }

  @override
  bool shouldRepaint(covariant CyberRadialGaugePainter oldDelegate) {
    return oldDelegate.value != value ||
        oldDelegate.animationProgress != animationProgress ||
        oldDelegate.color != color;
  }
}

class ForecastChartPainter extends CustomPainter {
  final List<dynamic> forecasting;
  final Color lineColor;

  ForecastChartPainter({
    required this.forecasting,
    required this.lineColor,
  });

  @override
  void paint(Canvas canvas, Size size) {
    if (forecasting.isEmpty) return;

    final int pointCount = forecasting.length;
    final double stepWidth = size.width / (pointCount - 1);

    // Find min and max for scaling
    double maxVal = 0.0;
    double minVal = 100.0;
    for (var point in forecasting) {
      final double val = (point['projected_risk_index'] as num).toDouble();
      if (val > maxVal) maxVal = val;
      if (val < minVal) minVal = val;
    }

    // Keep dynamic range bounded
    maxVal = max(maxVal + 5, 80.0);
    minVal = max(0.0, minVal - 10);
    final double range = maxVal - minVal;

    final List<Offset> points = [];
    for (int i = 0; i < pointCount; i++) {
      final double val = (forecasting[i]['projected_risk_index'] as num).toDouble();
      final double x = i * stepWidth;
      // Flip coordinate system (height is 0 at top)
      final double y = size.height - ((val - minVal) / range) * size.height * 0.7 - 10;
      points.add(Offset(x, y));
    }

    // Paint baseline guidelines
    final gridPaint = Paint()
      ..color = const Color(0xFF334155).withOpacity(0.3)
      ..strokeWidth = 1.0;

    canvas.drawLine(Offset(0, size.height - 10), Offset(size.width, size.height - 10), gridPaint);
    canvas.drawLine(Offset(0, 10), Offset(size.width, 10), gridPaint);

    // Paint Area gradient under the line
    final path = Path()..moveTo(0, size.height);
    for (var p in points) {
      path.lineTo(p.dx, p.dy);
    }
    path.lineTo(size.width, size.height);
    path.close();

    final fillPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: [
          lineColor.withOpacity(0.18),
          lineColor.withOpacity(0.0),
        ],
      ).createShader(Rect.fromLTWH(0, 0, size.width, size.height));

    canvas.drawPath(path, fillPaint);

    // Paint Connection line
    final linePaint = Paint()
      ..color = lineColor
      ..strokeWidth = 2.5
      ..style = PaintingStyle.stroke;

    final glowPaint = Paint()
      ..color = lineColor.withOpacity(0.3)
      ..strokeWidth = 5.5
      ..style = PaintingStyle.stroke;

    final connectionPath = Path()..moveTo(points.first.dx, points.first.dy);
    for (int i = 1; i < points.length; i++) {
      connectionPath.lineTo(points[i].dx, points[i].dy);
    }

    canvas.drawPath(connectionPath, glowPaint);
    canvas.drawPath(connectionPath, linePaint);

    // Paint data points and date labels
    final pointPaint = Paint()
      ..color = Colors.white
      ..style = PaintingStyle.fill;

    final borderPaint = Paint()
      ..color = lineColor
      ..strokeWidth = 1.5
      ..style = PaintingStyle.stroke;

    final textPainter = TextPainter(textDirection: TextDirection.ltr);

    for (int i = 0; i < points.length; i++) {
      // Draw indicator circle
      canvas.drawCircle(points[i], 3.5, pointPaint);
      canvas.drawCircle(points[i], 3.5, borderPaint);

      // Draw value text
      if (i % 2 == 0 || i == points.length - 1) {
        final valText = (forecasting[i]['projected_risk_index'] as num).toStringAsFixed(0);
        textPainter.text = TextSpan(
          text: '$valText%',
          style: TextStyle(
            color: lineColor,
            fontWeight: FontWeight.bold,
            fontSize: 9,
          ),
        );
        textPainter.layout();
        textPainter.paint(canvas, Offset(points[i].dx - textPainter.width / 2, points[i].dy - 16));

        // Draw date text
        final String rawDate = forecasting[i]['date'] ?? '';
        final String formattedDate = rawDate.length > 5 ? rawDate.substring(5) : rawDate; // MM-DD
        textPainter.text = TextSpan(
          text: formattedDate,
          style: const TextStyle(
            color: Color(0xFF64748B),
            fontSize: 8.5,
            fontWeight: FontWeight.bold,
          ),
        );
        textPainter.layout();
        textPainter.paint(canvas, Offset(points[i].dx - textPainter.width / 2, size.height + 2));
      }
    }
  }

  @override
  bool shouldRepaint(covariant ForecastChartPainter oldDelegate) {
    return oldDelegate.forecasting != forecasting || oldDelegate.lineColor != lineColor;
  }
}
