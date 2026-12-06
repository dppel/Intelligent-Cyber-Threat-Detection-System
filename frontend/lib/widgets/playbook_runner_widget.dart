import 'package:flutter/material.dart';
import '../services/intelligence_v2_service.dart';

class PlaybookRunnerWidget extends StatefulWidget {
  final int incidentId;

  const PlaybookRunnerWidget({
    super.key,
    required this.incidentId,
  });

  @override
  State<PlaybookRunnerWidget> createState() => _PlaybookRunnerWidgetState();
}

class _PlaybookRunnerWidgetState extends State<PlaybookRunnerWidget> {
  bool _isLoading = true;
  String _errorMessage = '';
  Map<String, dynamic> _playbook = {};
  int _activePhaseIndex = 0;
  bool _isExecuting = false;
  double _executionProgress = 0.0;
  final Map<int, List<bool>> _stepCompletion = {}; // Tracks completions of specific steps inside phases

  @override
  void initState() {
    super.initState();
    _loadPlaybook();
  }

  @override
  void didUpdateWidget(covariant PlaybookRunnerWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.incidentId != widget.incidentId) {
      setState(() => _isLoading = true);
      _loadPlaybook();
    }
  }

  Future<void> _loadPlaybook() async {
    try {
      final data = await IntelligenceV2Service.fetchPlaybookWorkflow(widget.incidentId);
      if (mounted) {
        setState(() {
          _playbook = data;
          _activePhaseIndex = 0;
          _isExecuting = false;
          _executionProgress = 0.0;
          _stepCompletion.clear();
          
          final List<dynamic> phases = _playbook['phases'] ?? [];
          for (int i = 0; i < phases.length; i++) {
            final List<dynamic> steps = phases[i]['steps'] ?? [];
            _stepCompletion[i] = List<bool>.filled(steps.length, false);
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

  void _simulatePhaseExecution() {
    if (_isExecuting) return;
    setState(() {
      _isExecuting = true;
      _executionProgress = 0.0;
    });

    // Animate fake action logs running down
    Future.doWhile(() async {
      await Future.delayed(const Duration(milliseconds: 150));
      if (!mounted) return false;
      setState(() {
        _executionProgress += 0.1;
      });
      if (_executionProgress >= 1.0) {
        final currentSteps = _stepCompletion[_activePhaseIndex];
        if (currentSteps != null) {
          for (int i = 0; i < currentSteps.length; i++) {
            currentSteps[i] = true;
          }
        }
        final List<dynamic> phases = _playbook['phases'] ?? [];
        _isExecuting = false;
        _executionProgress = 0.0;
        if (_activePhaseIndex < phases.length - 1) {
          _activePhaseIndex++;
        }
        return false;
      }
      return true;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return const SizedBox(
        height: 250,
        child: Center(
          child: CircularProgressIndicator(
            color: Colors.deepPurpleAccent,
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
            const Icon(Icons.warning_amber_rounded, color: Colors.orangeAccent, size: 32),
            const SizedBox(height: 8),
            const Text(
              'No active playbook mapping found',
              style: TextStyle(color: Colors.white, fontWeight: FontWeight.bold, fontSize: 13),
            ),
            const SizedBox(height: 4),
            Text(
              'Ensure incident IP has computed threat baselines. Details: $_errorMessage',
              textAlign: TextAlign.center,
              style: const TextStyle(color: Colors.grey, fontSize: 11),
            ),
          ],
        ),
      );
    }

    final String playbookName = _playbook['playbook_name'] ?? 'Default Mitigation Playbook';
    final String triggerReason = _playbook['trigger_reason'] ?? '';
    final List<dynamic> phases = _playbook['phases'] ?? [];

    return Container(
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A).withOpacity(0.9),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: Colors.deepPurpleAccent.withOpacity(0.2), width: 1.5),
        boxShadow: [
          BoxShadow(
            color: Colors.deepPurpleAccent.withOpacity(0.02),
            blurRadius: 16,
            spreadRadius: 2,
          ),
        ],
      ),
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Playbook Header Block
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Row(
                  children: [
                    const Icon(Icons.shield, color: Colors.deepPurpleAccent, size: 24),
                    const SizedBox(width: 10),
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          playbookName.toUpperCase(),
                          style: const TextStyle(
                            color: Colors.white,
                            fontWeight: FontWeight.bold,
                            fontSize: 14,
                            letterSpacing: 0.8,
                          ),
                        ),
                        const Text(
                          'AUTOMATED REACTION MITIGATION SEQUENCER',
                          style: TextStyle(
                            color: Colors.deepPurpleAccent,
                            fontSize: 8.5,
                            fontWeight: FontWeight.bold,
                            letterSpacing: 1.2,
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
                Text(
                  'CASE #${widget.incidentId}',
                  style: const TextStyle(
                    color: Color(0xFF64748B),
                    fontWeight: FontWeight.bold,
                    fontSize: 11,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            // Trigger rationale text block
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: const Color(0xFF1E293B).withOpacity(0.4),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: const Color(0xFF334155), width: 1.0),
              ),
              child: Row(
                children: [
                  const Icon(Icons.bolt, color: Colors.amberAccent, size: 18),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      'Triggered: $triggerReason',
                      style: const TextStyle(
                        color: Color(0xFF94A3B8),
                        fontSize: 11.5,
                        height: 1.35,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 24),
            // Playbook vertical timeline sequencer
            ListView.builder(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: phases.length,
              itemBuilder: (context, index) {
                final phase = phases[index];
                final String name = phase['phase_name'] ?? '';
                final List<dynamic> steps = phase['steps'] ?? [];
                final bool isCompleted = index < _activePhaseIndex;
                final bool isActive = index == _activePhaseIndex;

                Color stateColor;
                IconData stateIcon;
                if (isCompleted) {
                  stateColor = const Color(0xFF00F5D4); // Cyan check
                  stateIcon = Icons.check_circle_outlined;
                } else if (isActive) {
                  stateColor = Colors.deepPurpleAccent; // Active Purple
                  stateIcon = _isExecuting ? Icons.hourglass_empty : Icons.radio_button_checked;
                } else {
                  stateColor = const Color(0xFF334155); // Gray pending
                  stateIcon = Icons.radio_button_off;
                }

                return IntrinsicHeight(
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      // Timeline indicator line column
                      Column(
                        children: [
                          Container(
                            padding: const EdgeInsets.all(2),
                            decoration: BoxDecoration(
                              color: stateColor.withOpacity(0.08),
                              shape: BoxShape.circle,
                            ),
                            child: Icon(stateIcon, color: stateColor, size: 18),
                          ),
                          Expanded(
                            child: index == phases.length - 1
                                ? const SizedBox(height: 24)
                                : VerticalDivider(
                                    color: stateColor.withOpacity(0.35),
                                    thickness: 1.5,
                                    width: 22,
                                  ),
                          ),
                        ],
                      ),
                      const SizedBox(width: 16),
                      // Phase Content column
                      Expanded(
                        child: Padding(
                          padding: const EdgeInsets.only(bottom: 24),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                name.toUpperCase(),
                                style: TextStyle(
                                  color: isActive ? Colors.white : const Color(0xFF94A3B8),
                                  fontWeight: FontWeight.bold,
                                  fontSize: 12.5,
                                  letterSpacing: 0.5,
                                ),
                              ),
                              const SizedBox(height: 8),
                              // Sub-steps inside this phase
                              ...List.generate(steps.length, (sIdx) {
                                final isStepDone = isCompleted || (_stepCompletion[index]?[sIdx] ?? false);
                                return Padding(
                                  padding: const EdgeInsets.only(bottom: 6, top: 2),
                                  child: Row(
                                    children: [
                                      Icon(
                                        isStepDone ? Icons.check : Icons.arrow_right,
                                        color: isStepDone ? const Color(0xFF00F5D4) : const Color(0xFF64748B),
                                        size: 14,
                                      ),
                                      const SizedBox(width: 6),
                                      Expanded(
                                        child: Text(
                                          steps[sIdx],
                                          style: TextStyle(
                                            color: isStepDone ? const Color(0xFF64748B) : const Color(0xFFE2E8F0),
                                            fontSize: 11.5,
                                            decoration: isStepDone ? TextDecoration.lineThrough : null,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                );
                              }),
                              if (isActive && _isExecuting) ...[
                                const SizedBox(height: 10),
                                Row(
                                  children: [
                                    Expanded(
                                      child: ClipRRect(
                                        borderRadius: BorderRadius.circular(2),
                                        child: LinearProgressIndicator(
                                          value: _executionProgress,
                                          backgroundColor: const Color(0xFF1E293B),
                                          color: Colors.deepPurpleAccent,
                                          minHeight: 4,
                                        ),
                                      ),
                                    ),
                                    const SizedBox(width: 12),
                                    Text(
                                      '${(_executionProgress * 100).toStringAsFixed(0)}%',
                                      style: const TextStyle(
                                        color: Colors.deepPurpleAccent,
                                        fontWeight: FontWeight.bold,
                                        fontSize: 10,
                                      ),
                                    ),
                                  ],
                                ),
                              ],
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
            const SizedBox(height: 12),
            // Execute Trigger Button
            if (_activePhaseIndex < phases.length) ...[
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  style: ElevatedButton.styleFrom(
                    backgroundColor: _isExecuting ? const Color(0xFF1E293B) : Colors.deepPurpleAccent,
                    foregroundColor: Colors.white,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                    padding: const EdgeInsets.symmetric(vertical: 14),
                  ),
                  icon: _isExecuting
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: Colors.white,
                          ),
                        )
                      : const Icon(Icons.play_arrow, size: 18),
                  label: Text(
                    _isExecuting
                        ? 'EXECUTING CURRENT MITIGATION PHASE...'
                        : 'EXECUTE PLAYBOOK PHASE: ${(phases[_activePhaseIndex]['phase_name'] as String).toUpperCase()}',
                    style: const TextStyle(
                      fontWeight: FontWeight.bold,
                      fontSize: 11.5,
                      letterSpacing: 0.5,
                    ),
                  ),
                  onPressed: _isExecuting ? null : _simulatePhaseExecution,
                ),
              ),
            ] else ...[
              Container(
                padding: const EdgeInsets.symmetric(vertical: 14),
                width: double.infinity,
                decoration: BoxDecoration(
                  color: const Color(0xFF00F5D4).withOpacity(0.08),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: const Color(0xFF00F5D4).withOpacity(0.3), width: 1.2),
                ),
                child: const Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Icon(Icons.verified, color: Color(0xFF00F5D4), size: 18),
                    SizedBox(width: 10),
                    Text(
                      'PLAYBOOK CONTAINMENT SEQUENCER FULLY RESOLVED',
                      style: TextStyle(
                        color: Color(0xFF00F5D4),
                        fontWeight: FontWeight.bold,
                        fontSize: 11,
                        letterSpacing: 0.5,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
