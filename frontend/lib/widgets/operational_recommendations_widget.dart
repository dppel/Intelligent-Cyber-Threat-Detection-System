import 'package:flutter/material.dart';
import '../services/intelligence_v2_service.dart';

class OperationalRecommendationsWidget extends StatefulWidget {
  final String sourceIp;

  const OperationalRecommendationsWidget({
    super.key,
    required this.sourceIp,
  });

  @override
  State<OperationalRecommendationsWidget> createState() => _OperationalRecommendationsWidgetState();
}

class _OperationalRecommendationsWidgetState extends State<OperationalRecommendationsWidget> {
  bool _isLoading = true;
  String _errorMessage = '';
  List<dynamic> _recommendations = [];
  final Map<String, List<bool>> _checkedSteps = {}; // Tracks checked action items per action name

  @override
  void initState() {
    super.initState();
    _loadRecommendations();
  }

  @override
  void didUpdateWidget(covariant OperationalRecommendationsWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sourceIp != widget.sourceIp) {
      setState(() => _isLoading = true);
      _loadRecommendations();
    }
  }

  Future<void> _loadRecommendations() async {
    try {
      final recs = await IntelligenceV2Service.fetchOperationalRecommendations(widget.sourceIp);
      if (mounted) {
        setState(() {
          _recommendations = recs;
          _checkedSteps.clear();
          for (var r in _recommendations) {
            final String actionName = r['action'] ?? '';
            final List<dynamic> steps = r['steps'] ?? [];
            _checkedSteps[actionName] = List<bool>.filled(steps.length, false);
          }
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
        height: 250,
        child: Center(
          child: CircularProgressIndicator(
            color: Colors.pinkAccent,
          ),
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
              'Failed to retrieve operational actions',
              style: TextStyle(color: Colors.grey[200], fontWeight: FontWeight.bold, fontSize: 13),
            ),
            const SizedBox(height: 4),
            Text(
              _errorMessage,
              textAlign: TextAlign.center,
              style: const TextStyle(color: Colors.grey, fontSize: 11),
            ),
          ],
        ),
      );
    }

    if (_recommendations.isEmpty) {
      return Container(
        padding: const EdgeInsets.all(22),
        decoration: BoxDecoration(
          color: const Color(0xFF0F172A).withOpacity(0.85),
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: const Color(0xFF334155), width: 1.2),
        ),
        child: const Center(
          child: Text(
            'NO COMPROMISE OR ACTIONS DETECTED',
            style: TextStyle(
              color: Colors.grey,
              fontSize: 11,
              fontWeight: FontWeight.bold,
              letterSpacing: 1.0,
            ),
          ),
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              children: [
                const Icon(Icons.playlist_add_check, color: Colors.pinkAccent, size: 22),
                const SizedBox(width: 8),
                Text(
                  'EXPLAINABLE ACTION CHECKLIST (${widget.sourceIp})',
                  style: const TextStyle(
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
                _loadRecommendations();
              },
            ),
          ],
        ),
        const SizedBox(height: 14),
        ..._recommendations.map((rec) {
          final String action = rec['action'] ?? '';
          final String priority = rec['priority'] ?? 'Low';
          final String rationale = rec['rationale'] ?? '';
          final List<dynamic> steps = rec['steps'] ?? [];
          final bools = _checkedSteps[action] ?? List<bool>.filled(steps.length, false);

          Color priorityColor = Colors.grey;
          if (priority.toLowerCase() == 'critical') {
            priorityColor = const Color(0xFFFF2E93); // Pink
          } else if (priority.toLowerCase() == 'high') {
            priorityColor = Colors.orangeAccent;
          } else if (priority.toLowerCase() == 'medium') {
            priorityColor = Colors.yellowAccent;
          } else {
            priorityColor = const Color(0xFF00F5D4); // Cyan
          }

          int completedCount = bools.where((b) => b).length;
          double progressRatio = steps.isEmpty ? 0.0 : completedCount / steps.length;

          return Container(
            margin: const EdgeInsets.only(bottom: 14),
            decoration: BoxDecoration(
              color: const Color(0xFF0F172A).withOpacity(0.95),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: priorityColor.withOpacity(completedCount == steps.length ? 0.1 : 0.25),
                width: 1.2,
              ),
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(12),
              child: ExpansionTile(
                iconColor: priorityColor,
                collapsedIconColor: priorityColor.withOpacity(0.6),
                title: Row(
                  children: [
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                      decoration: BoxDecoration(
                        color: priorityColor.withOpacity(0.12),
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: priorityColor.withOpacity(0.4), width: 1.0),
                      ),
                      child: Text(
                        priority.toUpperCase(),
                        style: TextStyle(
                          color: priorityColor,
                          fontSize: 9,
                          fontWeight: FontWeight.bold,
                          letterSpacing: 0.5,
                        ),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        action,
                        style: TextStyle(
                          color: completedCount == steps.length ? const Color(0xFF64748B) : Colors.white,
                          fontWeight: FontWeight.bold,
                          fontSize: 13.5,
                          decoration: completedCount == steps.length ? TextDecoration.lineThrough : null,
                        ),
                      ),
                    ),
                  ],
                ),
                subtitle: Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(2),
                    child: LinearProgressIndicator(
                      value: progressRatio,
                      backgroundColor: const Color(0xFF1E293B),
                      color: progressRatio == 1.0 ? const Color(0xFF00F5D4) : priorityColor,
                      minHeight: 3,
                    ),
                  ),
                ),
                childrenPadding: const EdgeInsets.all(16),
                children: [
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.info_outline, color: Color(0xFF64748B), size: 16),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          rationale,
                          style: const TextStyle(
                            color: Color(0xFF94A3B8),
                            fontSize: 12,
                            height: 1.4,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  const Divider(color: Color(0xFF334155), height: 1),
                  const SizedBox(height: 12),
                  ...List.generate(steps.length, (index) {
                    return CheckboxListTile(
                      value: bools[index],
                      activeColor: progressRatio == 1.0 ? const Color(0xFF00F5D4) : priorityColor,
                      checkColor: const Color(0xFF0F172A),
                      contentPadding: EdgeInsets.zero,
                      controlAffinity: ListTileControlAffinity.leading,
                      title: Text(
                        steps[index],
                        style: TextStyle(
                          color: bools[index] ? const Color(0xFF64748B) : Colors.white,
                          fontSize: 12,
                          decoration: bools[index] ? TextDecoration.lineThrough : null,
                        ),
                      ),
                      onChanged: (val) {
                        setState(() {
                          bools[index] = val ?? false;
                        });
                      },
                    );
                  }),
                ],
              ),
            ),
          );
        }),
      ],
    );
  }
}
