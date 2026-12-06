import 'package:flutter/material.dart';
import '../services/intelligence_v3_service.dart';

class ForecastingGrowthWidget extends StatefulWidget {
  final String sourceIp;

  const ForecastingGrowthWidget({
    super.key,
    required this.sourceIp,
  });

  @override
  State<ForecastingGrowthWidget> createState() => _ForecastingGrowthWidgetState();
}

class _ForecastingGrowthWidgetState extends State<ForecastingGrowthWidget> {
  bool _isLoading = true;
  String _errorMessage = '';
  Map<String, dynamic> _forecastData = {};

  @override
  void initState() {
    super.initState();
    _loadForecast();
  }

  @override
  void didUpdateWidget(covariant ForecastingGrowthWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sourceIp != widget.sourceIp) {
      setState(() => _isLoading = true);
      _loadForecast();
    }
  }

  Future<void> _loadForecast() async {
    try {
      final data = await IntelligenceV3Service.fetchAnomalyGrowthForecast(widget.sourceIp);
      if (mounted) {
        setState(() {
          _forecastData = data;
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
        height: 280,
        child: Center(
          child: CircularProgressIndicator(color: Colors.pinkAccent),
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
              'Failed to load operational forecasting',
              style: TextStyle(color: Colors.grey[200], fontWeight: FontWeight.bold, fontSize: 13),
            ),
            const SizedBox(height: 4),
            Text(_errorMessage, textAlign: TextAlign.center, style: const TextStyle(color: Colors.grey, fontSize: 11)),
          ],
        ),
      );
    }

    final String summary = _forecastData['forecast_summary'] ?? 'Stable';
    final String velocity = _forecastData['growth_trend_velocity'] ?? 'Stable';
    final double expectedIncidents = (_forecastData['expected_incidents_24h'] as num?)?.toDouble() ?? 0.0;
    final double peak = (_forecastData['predicted_volume_peak'] as num?)?.toDouble() ?? 0.0;
    final List<dynamic> projections = _forecastData['hourly_projections'] ?? [];

    Color velocityColor = const Color(0xFF00F5D4); // Cyan (Stable)
    if (velocity.toLowerCase().contains('accelerating')) {
      velocityColor = const Color(0xFFFF2A6D); // Pink (Accelerating)
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              children: [
                const Icon(Icons.timeline, color: Colors.pinkAccent, size: 22),
                const SizedBox(width: 8),
                const Text(
                  '24-HOUR OPERATIONAL THREAT VELOCITY FORECAST',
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
              icon: const Icon(Icons.refresh, color: Colors.pinkAccent, size: 18),
              onPressed: () {
                setState(() => _isLoading = true);
                _loadForecast();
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
            border: Border.all(color: Colors.pinkAccent.withOpacity(0.25), width: 1.2),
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
                      Text(
                        'GROWTH TREND VELOCITY',
                        style: TextStyle(color: Colors.grey[500], fontSize: 9, fontWeight: FontWeight.bold, letterSpacing: 0.5),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        velocity.toUpperCase(),
                        style: TextStyle(color: velocityColor, fontSize: 14, fontWeight: FontWeight.bold, letterSpacing: 0.5),
                      ),
                    ],
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: [
                      Text(
                        'PEAK VOLUME FORECAST',
                        style: TextStyle(color: Colors.grey[500], fontSize: 9, fontWeight: FontWeight.bold, letterSpacing: 0.5),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        peak.toStringAsFixed(1),
                        style: const TextStyle(color: Colors.white70, fontSize: 14, fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: [
                      Text(
                        'EXPECTED INCIDENTS (24H)',
                        style: TextStyle(color: Colors.grey[500], fontSize: 9, fontWeight: FontWeight.bold, letterSpacing: 0.5),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        expectedIncidents.toStringAsFixed(1),
                        style: const TextStyle(color: Colors.white, fontSize: 14, fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: const Color(0xFF1E293B).withOpacity(0.4),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: const Color(0xFF334155), width: 1.0),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.info_outline, color: Colors.pinkAccent, size: 16),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        summary,
                        style: TextStyle(color: Colors.grey[300], fontSize: 11.5, height: 1.4),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),
              // Custom line chart canvas
              SizedBox(
                height: 180,
                width: double.infinity,
                child: CustomPaint(
                  painter: ForecastingChartPainter(
                    projections: projections,
                    accentColor: velocityColor,
                  ),
                ),
              ),
              const SizedBox(height: 10),
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: const [
                  Text('+4 Hours', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                  Text('+12 Hours', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                  Text('+24 Hours', style: TextStyle(color: Colors.grey, fontSize: 9, fontWeight: FontWeight.bold)),
                ],
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class ForecastingChartPainter extends CustomPainter {
  final List<dynamic> projections;
  final Color accentColor;

  ForecastingChartPainter({
    required this.projections,
    required this.accentColor,
  });

  @override
  void paint(Canvas canvas, Size size) {
    if (projections.isEmpty) return;

    final double width = size.width;
    final double height = size.height;

    // Draw background grid lines
    final Paint gridPaint = Paint()
      ..color = const Color(0xFF1E293B).withOpacity(0.5)
      ..strokeWidth = 1.0;

    for (int i = 1; i < 5; i++) {
      double y = height * (i / 5.0);
      canvas.drawLine(Offset(0, y), Offset(width, y), gridPaint);
    }
    for (int i = 1; i < 6; i++) {
      double x = width * (i / 6.0);
      canvas.drawLine(Offset(x, 0), Offset(x, height), gridPaint);
    }

    // Find limits
    double maxVolume = 0.0;
    for (var pt in projections) {
      double vol = (pt['projected_cumulative_anomalies'] as num).toDouble();
      if (vol > maxVolume) maxVolume = vol;
    }
    if (maxVolume == 0.0) maxVolume = 10.0;

    // Build points coordinates
    final List<Offset> points = [];
    final double stepX = width / (projections.length - 1);

    for (int i = 0; i < projections.length; i++) {
      double vol = (projections[i]['projected_cumulative_anomalies'] as num).toDouble();
      double x = i * stepX;
      // Invert Y coordinate since Canvas starts from top-left
      double y = height - (vol / maxVolume) * height * 0.85;
      points.add(Offset(x, y));
    }

    // Draw the gradient filled area under the curve
    final Path fillPath = Path()
      ..moveTo(0, height);
    for (var pt in points) {
      fillPath.lineTo(pt.dx, pt.dy);
    }
    fillPath.lineTo(width, height);
    fillPath.close();

    final Paint fillPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: [
          accentColor.withOpacity(0.25),
          accentColor.withOpacity(0.0),
        ],
      ).createShader(Rect.fromLTWH(0, 0, width, height));

    canvas.drawPath(fillPath, fillPaint);

    // Draw neon curve path
    final Path linePath = Path()
      ..moveTo(points[0].dx, points[0].dy);
    for (int i = 1; i < points.length; i++) {
      linePath.lineTo(points[i].dx, points[i].dy);
    }

    final Paint linePaint = Paint()
      ..color = accentColor
      ..strokeWidth = 3.0
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;

    canvas.drawPath(linePath, linePaint);

    // Draw glowing circles at each point
    for (int i = 0; i < points.length; i++) {
      final pt = points[i];
      
      // Draw outer soft glow
      final Paint glowPaint = Paint()
        ..color = accentColor.withOpacity(0.35)
        ..style = PaintingStyle.fill;
      canvas.drawCircle(pt, 8, glowPaint);

      // Draw inner solid circle
      final Paint solidPaint = Paint()
        ..color = Colors.white
        ..style = PaintingStyle.fill;
      canvas.drawCircle(pt, 3.5, solidPaint);
      
      final Paint borderPaint = Paint()
        ..color = accentColor
        ..strokeWidth = 1.5
        ..style = PaintingStyle.stroke;
      canvas.drawCircle(pt, 4.0, borderPaint);
    }
  }

  @override
  bool shouldRepaint(covariant ForecastingChartPainter oldDelegate) {
    return oldDelegate.projections != projections || oldDelegate.accentColor != accentColor;
  }
}
