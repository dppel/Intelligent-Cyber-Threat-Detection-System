import 'package:flutter/material.dart';

class ThreatBadge extends StatelessWidget {
  final String riskTier;

  const ThreatBadge({
    super.key,
    required this.riskTier,
  });

  @override
  Widget build(BuildContext context) {
    Color badgeColor;

    switch (riskTier.toLowerCase()) {
      case 'critical':
        badgeColor = const Color(0xFFEF4444); // Neon Red
        break;
      case 'high':
        badgeColor = const Color(0xFFF97316); // High Orange
        break;
      case 'medium':
        badgeColor = const Color(0xFFEAB308); // Warning Yellow
        break;
      case 'low':
      default:
        badgeColor = const Color(0xFF10B981); // Emerald Green
        break;
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: badgeColor.withOpacity(0.15),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: badgeColor.withOpacity(0.5),
          width: 1.2,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 6,
            height: 6,
            decoration: BoxDecoration(
              color: badgeColor,
              shape: BoxShape.circle,
              boxShadow: [
                BoxShadow(
                  color: badgeColor,
                  blurRadius: 4,
                  spreadRadius: 1,
                ),
              ],
            ),
          ),
          const SizedBox(width: 6),
          Text(
            riskTier.toUpperCase(),
            style: TextStyle(
              color: riskTier.toLowerCase() == 'medium' ? Colors.yellow[200] : badgeColor,
              fontSize: 11,
              fontWeight: FontWeight.bold,
              letterSpacing: 0.5,
            ),
          ),
        ],
      ),
    );
  }
}
