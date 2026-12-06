class AnalyticsModel {
  final int totalSuspiciousEvents;
  final Map<String, dynamic> anomalyStatistics;
  final Map<String, int> threatDistribution;
  final List<HostSummaryModel> analyticsSummaries;

  AnalyticsModel({
    required this.totalSuspiciousEvents,
    required this.anomalyStatistics,
    required this.threatDistribution,
    required this.analyticsSummaries,
  });

  factory AnalyticsModel.fromJson(Map<String, dynamic> json) {
    // Safely parse threat distribution
    final rawDistribution = json['threat_distribution'] as Map<String, dynamic>? ?? {};
    final distribution = rawDistribution.map(
      (key, value) => MapEntry(key, value is int ? value : int.parse(value.toString())),
    );

    // Safely parse host summaries
    final rawSummaries = json['analytics_summaries'] as List<dynamic>? ?? [];
    final summaries = rawSummaries
        .map((item) => HostSummaryModel.fromJson(item as Map<String, dynamic>))
        .toList();

    return AnalyticsModel(
      totalSuspiciousEvents: json['total_suspicious_events'] as int? ?? 0,
      anomalyStatistics: json['anomaly_statistics'] as Map<String, dynamic>? ?? {},
      threatDistribution: distribution,
      analyticsSummaries: summaries,
    );
  }

  factory AnalyticsModel.empty() {
    return AnalyticsModel(
      totalSuspiciousEvents: 0,
      anomalyStatistics: {
        'auth_anomalies_detected': 0,
        'auth_profiles_scanned': 0,
        'network_anomalies_detected': 0,
        'network_profiles_scanned': 0,
      },
      threatDistribution: {'Low': 0, 'Medium': 0, 'High': 0, 'Critical': 0},
      analyticsSummaries: [],
    );
  }
}

class HostSummaryModel {
  final String sourceIp;
  final double threatScore;
  final String riskTier;
  final List<String> ruleViolations;
  final double authConfidence;
  final double netConfidence;
  final String? lastUpdated;

  HostSummaryModel({
    required this.sourceIp,
    required this.threatScore,
    required this.riskTier,
    required this.ruleViolations,
    required this.authConfidence,
    required this.netConfidence,
    this.lastUpdated,
  });

  factory HostSummaryModel.fromJson(Map<String, dynamic> json) {
    final rawRules = json['rule_violations'] as List<dynamic>? ?? [];
    final rules = rawRules.map((e) => e.toString()).toList();

    return HostSummaryModel(
      sourceIp: json['source_ip'] as String? ?? 'Unknown',
      threatScore: (json['threat_score'] as num? ?? 0.0).toDouble(),
      riskTier: json['risk_tier'] as String? ?? 'Low',
      ruleViolations: rules,
      authConfidence: (json['auth_confidence'] as num? ?? 0.0).toDouble(),
      netConfidence: (json['net_confidence'] as num? ?? 0.0).toDouble(),
      lastUpdated: json['last_updated'] as String?,
    );
  }
}
