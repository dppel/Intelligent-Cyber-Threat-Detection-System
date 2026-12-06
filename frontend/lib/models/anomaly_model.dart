class AnomalyModel {
  final String sourceIp;
  final String profileType; // 'auth' or 'network'
  final int totalEvents;
  final double outOfHoursRatio;
  final Map<String, dynamic> metrics;
  final int isAnomaly; // -1 = Outlier Anomaly, 1 = Normal
  final double anomalyConfidence;

  AnomalyModel({
    required this.sourceIp,
    required this.profileType,
    required this.totalEvents,
    required this.outOfHoursRatio,
    required this.metrics,
    required this.isAnomaly,
    required this.anomalyConfidence,
  });

  factory AnomalyModel.fromJson(Map<String, dynamic> json) {
    // Dynamic schema checks because database behavioral profiles fold individual fields 
    // into a dynamic metrics map or serialize them flatly.
    final rawMetrics = json['metrics'] as Map<String, dynamic>? ?? {};
    
    // Extract base metrics
    return AnomalyModel(
      sourceIp: json['source_ip'] as String? ?? 'Unknown',
      profileType: json['profile_type'] as String? ?? 'auth',
      totalEvents: json['total_events'] as int? ?? 0,
      outOfHoursRatio: (json['out_of_hours_ratio'] as num? ?? 0.0).toDouble(),
      metrics: rawMetrics.isEmpty ? _extractMetrics(json) : rawMetrics,
      isAnomaly: json['is_anomaly'] as int? ?? 1,
      anomalyConfidence: (json['anomaly_confidence'] as num? ?? 0.0).toDouble(),
    );
  }

  // Fallback extraction if fields are flatly folded into JSON payload
  static Map<String, dynamic> _extractMetrics(Map<String, dynamic> json) {
    final Map<String, dynamic> calculated = {};
    if (json['profile_type'] == 'auth') {
      calculated['failed_logins'] = json['failed_logins'] ?? 0;
      calculated['failed_login_ratio'] = json['failed_login_ratio'] ?? 0.0;
      calculated['unique_users_targeted'] = json['unique_users_targeted'] ?? 0;
    } else {
      calculated['total_flows'] = json['total_flows'] ?? 0;
      calculated['total_bytes_sent'] = json['total_bytes_sent'] ?? 0;
      calculated['total_bytes_received'] = json['total_bytes_received'] ?? 0;
      calculated['bytes_sent_per_flow_avg'] = json['bytes_sent_per_flow_avg'] ?? 0.0;
      calculated['unique_ports_contacted'] = json['unique_ports_contacted'] ?? 0;
      calculated['scanned_ports_ratio'] = json['scanned_ports_ratio'] ?? 0.0;
    }
    return calculated;
  }

  bool get isFlagged => isAnomaly == -1;

  double get riskPercentage => anomalyConfidence * 100.0;
}
