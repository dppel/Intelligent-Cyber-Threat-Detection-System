class ThreatModel {
  final String sourceIp;
  final double threatScore;
  final String riskTier; // 'Low', 'Medium', 'High', 'Critical'
  final List<String> ruleViolations;
  final double authConfidence;
  final double netConfidence;
  final String? lastUpdated;

  ThreatModel({
    required this.sourceIp,
    required this.threatScore,
    required this.riskTier,
    required this.ruleViolations,
    required this.authConfidence,
    required this.netConfidence,
    this.lastUpdated,
  });

  factory ThreatModel.fromJson(Map<String, dynamic> json) {
    final rawRules = json['rule_violations'] as List<dynamic>? ?? [];
    final rules = rawRules.map((e) => e.toString()).toList();

    return ThreatModel(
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
