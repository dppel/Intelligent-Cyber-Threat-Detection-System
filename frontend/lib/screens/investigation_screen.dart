import 'dart:async';
import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import '../services/investigation_service.dart';
import '../intelligence/analyst_assist_panel.dart';

class InvestigationScreen extends StatefulWidget {
  const InvestigationScreen({super.key});

  @override
  State<InvestigationScreen> createState() => _InvestigationScreenState();
}

class _InvestigationScreenState extends State<InvestigationScreen> {
  bool _isLoading = true;
  String? _errorMessage;

  List<dynamic> _incidents = [];
  Map<String, dynamic>? _selectedIncident;
  bool _isLoadingDetails = false;

  final TextEditingModel _noteController = TextEditingModel();
  final _manualFormKey = GlobalKey<FormState>();
  
  String _newManualIp = '';
  String _newManualSeverity = 'High';
  String _newManualDesc = '';

  @override
  void initState() {
    super.initState();
    _loadIncidents();
  }

  Future<void> _loadIncidents() async {
    setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      final data = await InvestigationService.fetchIncidents();
      setState(() {
        _incidents = data;
        _isLoading = false;
      });
      
      // Auto-select first incident if catalog has elements and none is selected
      if (_incidents.isNotEmpty && _selectedIncident == null) {
        _selectIncident(_incidents.first['id']);
      }
    } catch (e) {
      setState(() {
        _errorMessage = e.toString();
        _isLoading = false;
      });
    }
  }

  Future<void> _selectIncident(int id) async {
    setState(() {
      _isLoadingDetails = true;
    });

    try {
      final details = await InvestigationService.fetchIncidentDetails(id);
      setState(() {
        _selectedIncident = details;
        _isLoadingDetails = false;
      });
    } catch (e) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to load incident details: $e')),
      );
      setState(() {
        _isLoadingDetails = false;
      });
    }
  }

  Future<void> _updateStatus(String newStatus) async {
    if (_selectedIncident == null) return;
    final id = _selectedIncident!['id'];
    
    try {
      await InvestigationService.updateStatus(id, newStatus);
      await _selectIncident(id);
      // Reload lists to show updated values
      final data = await InvestigationService.fetchIncidents();
      setState(() {
        _incidents = data;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Incident #$id status set to $newStatus.')),
      );
    } catch (e) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to update status: $e')),
      );
    }
  }

  Future<void> _submitNote() async {
    if (_selectedIncident == null || _noteController.text.trim().isEmpty) return;
    final id = _selectedIncident!['id'];
    final comment = _noteController.text.trim();
    
    try {
      await InvestigationService.addNote(id, 'SOC Analyst', comment);
      _noteController.clear();
      await _selectIncident(id);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Investigation note added successfully.')),
      );
    } catch (e) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to submit comment: $e')),
      );
    }
  }

  void _showCreateIncidentDialog() {
    showDialog(
      context: context,
      builder: (context) {
        return AlertDialog(
          backgroundColor: const Color(0xFF0F172A),
          title: Text(
            'MANUAL SECURITY TICKET',
            style: GoogleFonts.orbitron(color: Colors.white, fontSize: 16, fontWeight: FontWeight.bold),
          ),
          content: Form(
            key: _manualFormKey,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextFormField(
                    decoration: const InputDecoration(
                      labelText: 'Host IP Address',
                      labelStyle: TextStyle(color: Color(0xFF64748B)),
                      enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Color(0xFF1E293B))),
                    ),
                    style: const TextStyle(color: Colors.white),
                    validator: (v) => v == null || v.trim().isEmpty ? 'Enter valid IP' : null,
                    onSaved: (v) => _newManualIp = v!,
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    initialValue: _newManualSeverity,
                    dropdownColor: const Color(0xFF0F172A),
                    decoration: const InputDecoration(
                      labelText: 'Severity Rating',
                      labelStyle: TextStyle(color: Color(0xFF64748B)),
                    ),
                    items: const [
                      DropdownMenuItem(value: 'Low', child: Text('Low', style: TextStyle(color: Colors.white))),
                      DropdownMenuItem(value: 'Medium', child: Text('Medium', style: TextStyle(color: Colors.white))),
                      DropdownMenuItem(value: 'High', child: Text('High', style: TextStyle(color: Colors.white))),
                      DropdownMenuItem(value: 'Critical', child: Text('Critical', style: TextStyle(color: Colors.white))),
                    ],
                    onChanged: (v) => setState(() => _newManualSeverity = v!),
                  ),
                  const SizedBox(height: 12),
                  TextFormField(
                    decoration: const InputDecoration(
                      labelText: 'Forensic Description',
                      labelStyle: TextStyle(color: Color(0xFF64748B)),
                      enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Color(0xFF1E293B))),
                    ),
                    style: const TextStyle(color: Colors.white),
                    maxLines: 3,
                    validator: (v) => v == null || v.trim().isEmpty ? 'Enter description' : null,
                    onSaved: (v) => _newManualDesc = v!,
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('CANCEL', style: TextStyle(color: Color(0xFF64748B))),
            ),
            ElevatedButton(
              onPressed: () async {
                if (_manualFormKey.currentState!.validate()) {
                  _manualFormKey.currentState!.save();
                  Navigator.pop(context);
                  
                  try {
                    await InvestigationService.createIncident(_newManualIp, _newManualSeverity, _newManualDesc);
                    _loadIncidents();
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Manual incident ticket created.')),
                    );
                  } catch (e) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('Failed to create manual incident: $e')),
                    );
                  }
                }
              },
              style: ElevatedButton.styleFrom(backgroundColor: const Color(0xFF3B82F6)),
              child: const Text('GENERATE TICKET', style: TextStyle(color: Colors.white)),
            ),
          ],
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isWideScreen = MediaQuery.of(context).size.width > 1000;

    return Scaffold(
      backgroundColor: Colors.transparent,
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _showCreateIncidentDialog,
        backgroundColor: const Color(0xFF3B82F6),
        icon: const Icon(Icons.add, color: Colors.white),
        label: Text('NEW INCIDENT', style: GoogleFonts.orbitron(color: Colors.white, fontSize: 10, fontWeight: FontWeight.bold, letterSpacing: 0.5)),
      ),
      body: _isLoading
          ? const Center(child: CircularProgressIndicator(color: Color(0xFF3B82F6)))
          : _errorMessage != null
              ? Center(
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const Icon(Icons.error_outline, color: Colors.redAccent, size: 48),
                      const SizedBox(height: 16),
                      Text('FAILED TO QUERY INCIDENTS CATALOG', style: GoogleFonts.orbitron(color: Colors.white, fontSize: 14, fontWeight: FontWeight.bold)),
                      const SizedBox(height: 8),
                      Text(_errorMessage!, style: const TextStyle(color: Color(0xFF64748B))),
                      const SizedBox(height: 16),
                      ElevatedButton(onPressed: _loadIncidents, child: const Text('RETRY QUERY')),
                    ],
                  ),
                )
              : Padding(
                  padding: const EdgeInsets.all(20.0),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      _buildHeader(theme),
                      const SizedBox(height: 24),
                      Expanded(
                        child: isWideScreen
                            ? Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Expanded(flex: 3, child: _buildIncidentCatalog(theme)),
                                  const SizedBox(width: 20),
                                  Expanded(flex: 4, child: _buildIncidentForensicDetails(theme)),
                                ],
                              )
                            : SingleChildScrollView(
                                child: Column(
                                  children: [
                                    _buildIncidentCatalog(theme),
                                    const SizedBox(height: 24),
                                    _buildIncidentForensicDetails(theme),
                                  ],
                                ),
                              ),
                      ),
                    ],
                  ),
                ),
    );
  }

  Widget _buildHeader(ThemeData theme) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'ANALYST CYBER INVESTIGATION CONSOLE',
              style: theme.textTheme.bodyMedium?.copyWith(
                color: const Color(0xFF3B82F6),
                fontWeight: FontWeight.bold,
                letterSpacing: 1.5,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              'Incident Response Tickets',
              style: theme.textTheme.headlineSmall?.copyWith(
                color: Colors.white,
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
        IconButton(
          onPressed: _loadIncidents,
          icon: const Icon(Icons.refresh, color: Color(0xFF64748B)),
          tooltip: 'Refresh Catalog',
        ),
      ],
    );
  }

  Widget _buildIncidentCatalog(ThemeData theme) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.assignment_outlined, color: Color(0xFF8B5CF6), size: 18),
              const SizedBox(width: 8),
              Text(
                'INCIDENT CASE CATALOG',
                style: GoogleFonts.orbitron(
                  color: Colors.white,
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (_incidents.isEmpty)
            const Expanded(
              child: Center(
                child: Text('No active incidents reported in the database.', style: TextStyle(color: Color(0xFF475569))),
              ),
            )
          else
            Expanded(
              child: ListView.separated(
                itemCount: _incidents.length,
                separatorBuilder: (_, __) => const SizedBox(height: 12),
                itemBuilder: (context, index) {
                  final inc = _incidents[index];
                  final isSelected = _selectedIncident != null && _selectedIncident!['id'] == inc['id'];
                  final badgeColor = _getSeverityColor(inc['severity']);

                  return InkWell(
                    onTap: () => _selectIncident(inc['id']),
                    borderRadius: BorderRadius.circular(8),
                    child: Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: isSelected ? const Color(0xFF1E293B) : const Color(0xFF131B2E),
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: isSelected ? const Color(0xFF3B82F6) : const Color(0xFF1E293B),
                          width: 1,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Text(
                                'CASE #${inc['id']}',
                                style: GoogleFonts.orbitron(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
                              ),
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                                decoration: BoxDecoration(
                                  color: badgeColor.withOpacity(0.12),
                                  borderRadius: BorderRadius.circular(4),
                                  border: Border.all(color: badgeColor.withOpacity(0.3), width: 0.5),
                                ),
                                child: Text(
                                  inc['severity'].toString().toUpperCase(),
                                  style: TextStyle(color: badgeColor, fontSize: 9, fontWeight: FontWeight.bold),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          Text(
                            'Target IP: ${inc['source_ip']}',
                            style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 11, fontWeight: FontWeight.w600),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            inc['description'].toString(),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(color: Color(0xFF64748B), fontSize: 10),
                          ),
                        ],
                      ),
                    ),
                  );
                },
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildIncidentForensicDetails(ThemeData theme) {
    if (_selectedIncident == null) {
      return Container(
        padding: const EdgeInsets.all(20),
        decoration: BoxDecoration(
          color: const Color(0xFF0F172A),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: const Color(0xFF1E293B)),
        ),
        child: const Center(
          child: Text('Select an incident to view forensic timeline reports.', style: TextStyle(color: Color(0xFF475569))),
        ),
      );
    }

    if (_isLoadingDetails) {
      return const Center(child: CircularProgressIndicator(color: Color(0xFF3B82F6)));
    }

    final id = _selectedIncident!['id'];
    final ip = _selectedIncident!['source_ip'];
    final status = _selectedIncident!['status'] ?? 'Open';
    final notes = _selectedIncident!['analyst_notes'] as List<dynamic>? ?? [];
    final timeline = _selectedIncident!['timeline'] as List<dynamic>? ?? [];

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF0F172A),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFF1E293B)),
      ),
      child: DefaultTabController(
        length: 4,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _buildIncidentHeaderCard(id, ip, status),
            const SizedBox(height: 16),
            const TabBar(
              dividerColor: Color(0xFF1E293B),
              indicatorColor: Color(0xFF3B82F6),
              labelColor: Colors.white,
              unselectedLabelColor: Color(0xFF64748B),
              labelStyle: TextStyle(fontSize: 10, fontWeight: FontWeight.bold, letterSpacing: 0.5),
              tabs: [
                Tab(text: 'CHRONO TIMELINE'),
                Tab(text: 'ANALYST DISCUSSION'),
                Tab(text: 'FORENSICS'),
                Tab(text: 'COGNITIVE ASSIST'),
              ],
            ),
            const SizedBox(height: 16),
            Expanded(
              child: TabBarView(
                children: [
                  _buildChronologyTimeline(timeline),
                  _buildDiscussionForum(notes),
                  _buildForensicDetectionsCard(),
                  AnalystAssistPanel(sourceIp: ip),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildIncidentHeaderCard(int id, String ip, String status) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: const Color(0xFF131B2E),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: const Color(0xFF1E293B), width: 0.5),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'INVESTIGATIVE FILE: CASE #$id',
                style: GoogleFonts.orbitron(color: Colors.white, fontSize: 12, fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 4),
              Text(
                'Target host network IP: $ip',
                style: const TextStyle(color: Color(0xFF64748B), fontSize: 10),
              ),
            ],
          ),
          // Drop down lifecycle state updates
          DropdownButton<String>(
            value: status,
            dropdownColor: const Color(0xFF131B2E),
            underline: const SizedBox(),
            style: const TextStyle(fontSize: 11, fontWeight: FontWeight.bold),
            items: const [
              DropdownMenuItem(value: 'Open', child: Text('OPEN', style: TextStyle(color: Colors.redAccent))),
              DropdownMenuItem(value: 'Investigating', child: Text('INVESTIGATING', style: TextStyle(color: Colors.orangeAccent))),
              DropdownMenuItem(value: 'Resolved', child: Text('RESOLVED', style: TextStyle(color: Colors.greenAccent))),
            ],
            onChanged: (v) {
              if (v != null) {
                _updateStatus(v);
              }
            },
          ),
        ],
      ),
    );
  }

  Widget _buildChronologyTimeline(List<dynamic> timeline) {
    if (timeline.isEmpty) {
      return const Center(child: Text('No chronological logs available for host IP.', style: TextStyle(color: Color(0xFF475569))));
    }

    return ListView.builder(
      itemCount: timeline.length,
      itemBuilder: (context, index) {
        final ev = timeline[index];
        final type = ev['event_type'] ?? '';
        final title = ev['title'] ?? '';
        final desc = ev['description'] ?? '';
        final category = ev['category'] ?? '';
        final timestamp = ev['timestamp'] ?? '';

        final isQuarantine = type.toString().contains('quarantine');
        final isAuth = category == 'authentication';
        final isThreat = type == 'threat_evaluation';
        
        final iconColor = isQuarantine
            ? Colors.redAccent
            : (isAuth ? Colors.orangeAccent : (isThreat ? Colors.purpleAccent : const Color(0xFF3B82F6)));

        return IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Chronology node line
              Column(
                children: [
                  Container(
                    width: 10,
                    height: 10,
                    decoration: BoxDecoration(shape: BoxShape.circle, color: iconColor),
                  ),
                  Expanded(
                    child: Container(
                      width: 1,
                      color: const Color(0xFF1E293B),
                    ),
                  ),
                ],
              ),
              const SizedBox(width: 12),
              // Chronology contents
              Expanded(
                child: Padding(
                  padding: const EdgeInsets.only(bottom: 16.0),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Text(
                            title.toString().toUpperCase(),
                            style: const TextStyle(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
                          ),
                          Text(
                            timestamp.toString().substring(11, 19),
                            style: const TextStyle(color: Color(0xFF475569), fontSize: 9),
                          ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text(desc, style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 10)),
                    ],
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }

  Widget _buildDiscussionForum(List<dynamic> notes) {
    return Column(
      children: [
        Expanded(
          child: notes.isEmpty
              ? const Center(child: Text('No comments recorded in case discussion yet.', style: TextStyle(color: Color(0xFF475569))))
              : ListView.separated(
                  itemCount: notes.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 10),
                  itemBuilder: (context, index) {
                    final note = notes[index];
                    final author = note['author'] ?? 'Operator';
                    final body = note['note'] ?? '';
                    final isSystem = author.toString().contains('system');

                    return Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: isSystem ? const Color(0xFF131B2E) : const Color(0xFF1E293B).withOpacity(0.4),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(color: const Color(0xFF1E293B), width: 0.5),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Text(
                                author.toString().toUpperCase(),
                                style: TextStyle(
                                  color: isSystem ? const Color(0xFF8B5CF6) : const Color(0xFF3B82F6),
                                  fontSize: 9,
                                  fontWeight: FontWeight.bold,
                                  letterSpacing: 0.5,
                                ),
                              ),
                              Text(
                                note['timestamp']?.toString().substring(11, 16) ?? '',
                                style: const TextStyle(color: Color(0xFF475569), fontSize: 8),
                              ),
                            ],
                          ),
                          const SizedBox(height: 6),
                          Text(body, style: const TextStyle(color: Color(0xFFCBD5E1), fontSize: 10)),
                        ],
                      ),
                    );
                  },
                ),
        ),
        const SizedBox(height: 12),
        // Add note form
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: _noteController,
                style: const TextStyle(color: Colors.white, fontSize: 11),
                decoration: const InputDecoration(
                  hintText: 'Enter observation comments...',
                  hintStyle: TextStyle(color: Color(0xFF475569)),
                  fillColor: Color(0xFF131B2E),
                  filled: true,
                  border: OutlineInputBorder(borderSide: BorderSide(color: Color(0xFF1E293B))),
                ),
              ),
            ),
            const SizedBox(width: 8),
            IconButton(
              onPressed: _submitNote,
              icon: const Icon(Icons.send, color: Color(0xFF3B82F6)),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildForensicDetectionsCard() {
    final forensic = _selectedIncident!['forensic_analysis'] ?? {};
    final patterns = forensic['patterns_detected'] as List<dynamic>? ?? [];
    final summary = forensic['forensic_summary'] ?? '';
    final score = forensic['risk_score'] ?? 0.0;

    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'FORENSIC BEHAVIOR RISK SCORE',
                style: GoogleFonts.orbitron(color: const Color(0xFF94A3B8), fontSize: 11, fontWeight: FontWeight.bold),
              ),
              Text(
                '${score.toStringAsFixed(1)}%',
                style: GoogleFonts.orbitron(color: const Color(0xFFEF4444), fontSize: 16, fontWeight: FontWeight.bold),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(summary, style: const TextStyle(color: Color(0xFF94A3B8), fontSize: 11, fontStyle: FontStyle.italic)),
          const SizedBox(height: 16),
          Text(
            'CORRELATED THREAT PATTERNS',
            style: GoogleFonts.orbitron(color: const Color(0xFF64748B), fontSize: 10, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 8),
          if (patterns.isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 16.0),
              child: Center(
                child: Text('No historical sequence threat patterns flagged.', style: TextStyle(color: Color(0xFF475569), fontSize: 11)),
              ),
            )
          else
            ...patterns.map((p) {
              final severityColor = _getSeverityColor(p['severity']);
              return Card(
                color: const Color(0xFF131B2E),
                margin: const EdgeInsets.only(bottom: 10),
                shape: RoundedRectangleBorder(
                  side: BorderSide(color: const Color(0xFF1E293B), width: 0.5),
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Text(
                            p['pattern_name'].toString().toUpperCase(),
                            style: const TextStyle(color: Colors.white, fontSize: 11, fontWeight: FontWeight.bold),
                          ),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                            decoration: BoxDecoration(
                              color: severityColor.withOpacity(0.12),
                              borderRadius: BorderRadius.circular(4),
                            ),
                            child: Text(
                              p['severity'].toString().toUpperCase(),
                              style: TextStyle(color: severityColor, fontSize: 8, fontWeight: FontWeight.bold),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(p['details'], style: const TextStyle(color: Color(0xFFCBD5E1), fontSize: 10)),
                    ],
                  ),
                ),
              );
            }),
        ],
      ),
    );
  }

  Color _getSeverityColor(dynamic severity) {
    final s = severity.toString().toLowerCase();
    if (s.contains('crit')) return const Color(0xFFEF4444);
    if (s.contains('high')) return const Color(0xFFF59E0B);
    if (s.contains('med')) return const Color(0xFF3B82F6);
    return const Color(0xFF10B981);
  }
}

// Simple Model helper class to mock controller triggers in widgets
class TextEditingModel extends TextEditingController {}
