import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/analytics_provider.dart';
import '../widgets/anomaly_tile.dart';

class AnomaliesScreen extends StatefulWidget {
  const AnomaliesScreen({super.key});

  @override
  State<AnomaliesScreen> createState() => _AnomaliesScreenState();
}

class _AnomaliesScreenState extends State<AnomaliesScreen> {
  String _selectedLogType = 'auth';
  final _filenameController = TextEditingController(text: 'custom_soc_events.csv');
  final _csvDataController = TextEditingController();

  // Presets of CSV logs for seamless user interaction
  final Map<String, String> _presets = {
    'Brute Force Attack': 
        'timestamp,source_ip,event_type,user_targeted,status\n'
        '2026-05-21T01:10:00,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:05,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:10,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:15,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:20,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:25,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:30,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:35,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:40,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:45,192.168.1.105,login,admin,failed\n'
        '2026-05-21T01:10:50,192.168.1.105,login,admin,failed',
    'Port Scan Recon': 
        'timestamp,source_ip,destination_ip,destination_port,bytes_sent,bytes_received\n'
        '2026-05-21T02:00:00,10.0.0.50,192.168.1.1,21,40,40\n'
        '2026-05-21T02:00:01,10.0.0.50,192.168.1.1,22,40,40\n'
        '2026-05-21T02:00:02,10.0.0.50,192.168.1.1,23,40,40\n'
        '2026-05-21T02:00:03,10.0.0.50,192.168.1.1,80,40,40\n'
        '2026-05-21T02:00:04,10.0.0.50,192.168.1.1,443,40,40\n'
        '2026-05-21T02:00:05,10.0.0.50,192.168.1.1,8080,40,40\n'
        '2026-05-21T02:00:06,10.0.0.50,192.168.1.1,3306,40,40\n'
        '2026-05-21T02:00:07,10.0.0.50,192.168.1.1,5432,40,40\n'
        '2026-05-21T02:00:08,10.0.0.50,192.168.1.1,27017,40,40\n'
        '2026-05-21T02:00:09,10.0.0.50,192.168.1.1,6379,40,40',
    'Standard Business Traffic':
        'timestamp,source_ip,destination_ip,destination_port,bytes_sent,bytes_received\n'
        '2026-05-21T09:00:00,192.168.1.12,142.250.190.46,443,1500,8500\n'
        '2026-05-21T09:05:00,192.168.1.12,142.250.190.46,443,1200,9200\n'
        '2026-05-21T09:10:00,192.168.1.12,142.250.190.46,443,2400,12500'
  };

  @override
  void dispose() {
    _filenameController.dispose();
    _csvDataController.dispose();
    super.dispose();
  }

  void _loadPreset(String key) {
    setState(() {
      _selectedLogType = key.contains('Auth') || key.contains('Force') ? 'auth' : 'network';
      _csvDataController.text = _presets[key]!;
      _filenameController.text = '${key.toLowerCase().replaceAll(' ', '_')}_events.csv';
    });
  }

  void _triggerUpload(BuildContext context, AnalyticsProvider provider) async {
    if (_csvDataController.text.trim().isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please select a preset or paste CSV data logs first.'),
          backgroundColor: Colors.orangeAccent,
        ),
      );
      return;
    }

    final bytes = utf8.encode(_csvDataController.text.trim());
    await provider.uploadLogFile(
      _selectedLogType,
      _filenameController.text.trim(),
      bytes,
    );

    if (provider.hasError) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Log upload error: ${provider.errorMessage}'),
          backgroundColor: Colors.redAccent,
        ),
      );
    } else if (provider.uploadSuccessMessage != null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(provider.uploadSuccessMessage!),
          backgroundColor: const Color(0xFF10B981),
        ),
      );
      _csvDataController.clear();
      provider.clearSuccessMessage();
    }
  }

  void _triggerRetraining(BuildContext context, AnalyticsProvider provider) async {
    final theme = Theme.of(context);
    
    // Show a premium visual overlay when retraining ML models
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (context) {
        return Dialog(
          backgroundColor: const Color(0xFF0F172A),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 32, horizontal: 24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const SizedBox(
                  width: 50,
                  height: 50,
                  child: CircularProgressIndicator(
                    strokeWidth: 3.5,
                    color: Color(0xFF8B5CF6),
                  ),
                ),
                const SizedBox(height: 24),
                Text(
                  'RETRAINING ML MODELS',
                  style: theme.textTheme.titleMedium?.copyWith(
                    color: Colors.white,
                    fontWeight: FontWeight.bold,
                    letterSpacing: 1.0,
                  ),
                ),
                const SizedBox(height: 8),
                const Text(
                  'Fitting Isolation Forest estimators on security profiles...',
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    color: Color(0xFF64748B),
                    fontSize: 12,
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );

    await provider.retrainModels();
    
    // Dismiss overlay
    if (context.mounted) Navigator.of(context).pop();

    if (provider.hasError) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Retraining error: ${provider.errorMessage}'),
          backgroundColor: Colors.redAccent,
        ),
      );
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Isolation Forest models calibrated successfully!'),
          backgroundColor: Color(0xFF10B981),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final provider = Provider.of<AnalyticsProvider>(context);

    // Group anomalies to show outliers first
    final anomalous = provider.anomaliesList.where((a) => a.isFlagged).toList();
    final normal = provider.anomaliesList.where((a) => !a.isFlagged).toList();
    final sortedAnomalies = [...anomalous, ...normal];

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Header Action Box
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'AI ANOMALY PIPELINE',
                      style: theme.textTheme.bodyMedium?.copyWith(
                        color: const Color(0xFF8B5CF6),
                        fontWeight: FontWeight.bold,
                        letterSpacing: 1.5,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Isolation Forest Detector',
                      style: theme.textTheme.headlineSmall?.copyWith(
                        color: Colors.white,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ],
                ),
                ElevatedButton.icon(
                  onPressed: provider.isRetraining ? null : () => _triggerRetraining(context, provider),
                  icon: const Icon(Icons.psychology_outlined, size: 18),
                  label: const Text('CALIBRATE ML'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: const Color(0xFF8B5CF6),
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(10),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 24),

            // Ingestion Form / presets widget
            Container(
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                color: const Color(0xFF1E293B).withOpacity(0.5),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(
                  color: const Color(0xFF334155),
                  width: 1.0,
                ),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'TELEMETRY LOGS INGESTION',
                    style: TextStyle(
                      color: Colors.white,
                      fontSize: 13,
                      fontWeight: FontWeight.bold,
                      letterSpacing: 0.5,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Simulate network & auth feeds by pasting CSV records or selecting presets',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: const Color(0xFF64748B),
                    ),
                  ),
                  const SizedBox(height: 16),
                  
                  // Presets Chips
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: _presets.keys.map((key) {
                      return ActionChip(
                        label: Text(key),
                        backgroundColor: const Color(0xFF1E293B),
                        surfaceTintColor: Colors.transparent,
                        labelStyle: const TextStyle(
                          color: Color(0xFF94A3B8),
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                        ),
                        onPressed: () => _loadPreset(key),
                        side: const BorderSide(color: Color(0xFF334155)),
                      );
                    }).toList(),
                  ),
                  const SizedBox(height: 16),
                  
                  // Log type & filename fields
                  Row(
                    children: [
                      Expanded(
                        flex: 1,
                        child: DropdownButtonFormField<String>(
                          initialValue: _selectedLogType,
                          dropdownColor: const Color(0xFF1E293B),
                          decoration: InputDecoration(
                            labelText: 'Log Type',
                            labelStyle: const TextStyle(color: Color(0xFF64748B)),
                            contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(8),
                              borderSide: const BorderSide(color: Color(0xFF334155)),
                            ),
                            enabledBorder: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(8),
                              borderSide: const BorderSide(color: Color(0xFF334155)),
                            ),
                          ),
                          style: const TextStyle(color: Colors.white, fontSize: 13),
                          items: const [
                            DropdownMenuItem(value: 'auth', child: Text('Authentication')),
                            DropdownMenuItem(value: 'network', child: Text('Network Flow')),
                          ],
                          onChanged: (val) {
                            if (val != null) {
                              setState(() {
                                _selectedLogType = val;
                              });
                            }
                          },
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        flex: 2,
                        child: TextField(
                          controller: _filenameController,
                          style: const TextStyle(color: Colors.white, fontSize: 13),
                          decoration: InputDecoration(
                            labelText: 'Target Filename',
                            labelStyle: const TextStyle(color: Color(0xFF64748B)),
                            contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(8),
                              borderSide: const BorderSide(color: Color(0xFF334155)),
                            ),
                            enabledBorder: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(8),
                              borderSide: const BorderSide(color: Color(0xFF334155)),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  
                  // Paste field
                  TextField(
                    controller: _csvDataController,
                    maxLines: 4,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      color: Colors.white,
                      fontSize: 12,
                    ),
                    decoration: InputDecoration(
                      hintText: 'Paste CSV log rows here...\ne.g. timestamp,source_ip,...',
                      hintStyle: const TextStyle(color: Color(0xFF475569)),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(8),
                        borderSide: const BorderSide(color: Color(0xFF334155)),
                      ),
                      enabledBorder: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(8),
                        borderSide: const BorderSide(color: Color(0xFF334155)),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  
                  // Ingest action button
                  SizedBox(
                    width: double.infinity,
                    child: ElevatedButton.icon(
                      onPressed: provider.isUploading ? null : () => _triggerUpload(context, provider),
                      icon: provider.isUploading
                          ? const SizedBox(
                              width: 14,
                              height: 14,
                              child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                            )
                          : const Icon(Icons.cloud_upload_outlined, size: 18),
                      label: Text(provider.isUploading ? 'INGESTING TELEMETRY...' : 'INGEST SECURITY EVENT LOGS'),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: const Color(0xFF10B981),
                        foregroundColor: Colors.white,
                        padding: const EdgeInsets.symmetric(vertical: 14),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(10),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 24),

            // Real-Time Ingested Anomalies Ticker
            if (provider.anomaliesList.any((a) => a.isFlagged)) ...[
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                margin: const EdgeInsets.only(bottom: 20),
                decoration: BoxDecoration(
                  color: const Color(0xFF0F172A),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    color: const Color(0xFF8B5CF6).withOpacity(0.4),
                    width: 1.0,
                  ),
                  boxShadow: [
                    BoxShadow(
                      color: const Color(0xFF8B5CF6).withOpacity(0.1),
                      blurRadius: 8,
                      spreadRadius: 1,
                    ),
                  ],
                ),
                child: Row(
                  children: [
                    const Icon(Icons.wifi_tethering, color: Color(0xFF8B5CF6), size: 14),
                    const SizedBox(width: 8),
                    const Text(
                      'LIVE OUTLIERS:',
                      style: TextStyle(
                        color: Color(0xFF8B5CF6),
                        fontSize: 10,
                        fontWeight: FontWeight.bold,
                        letterSpacing: 0.5,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: SizedBox(
                        height: 32,
                        child: ListView.builder(
                          scrollDirection: Axis.horizontal,
                          itemCount: provider.anomaliesList.where((a) => a.isFlagged).length,
                          itemBuilder: (context, index) {
                            final anomaly = provider.anomaliesList.where((a) => a.isFlagged).toList()[index];
                            final isAuth = anomaly.profileType == 'auth';
                            return Container(
                              margin: const EdgeInsets.only(right: 8),
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                              decoration: BoxDecoration(
                                color: const Color(0xFFEF4444).withOpacity(0.12),
                                borderRadius: BorderRadius.circular(6),
                                border: Border.all(
                                  color: const Color(0xFFEF4444).withOpacity(0.4),
                                  width: 0.8,
                                ),
                              ),
                              child: Row(
                                children: [
                                  const Icon(Icons.error_outline, color: Color(0xFFEF4444), size: 12),
                                  const SizedBox(width: 4),
                                  Text(
                                    anomaly.sourceIp,
                                    style: const TextStyle(
                                      color: Colors.white,
                                      fontSize: 10,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                  const SizedBox(width: 4),
                                  Text(
                                    isAuth ? 'AUTH' : 'NET',
                                    style: TextStyle(
                                      color: isAuth ? const Color(0xFF93C5FD) : const Color(0xFFC084FC),
                                      fontSize: 8,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                  const SizedBox(width: 4),
                                  Text(
                                    '${(anomaly.anomalyConfidence * 100).toStringAsFixed(0)}% Score',
                                    style: const TextStyle(
                                      color: Color(0xFFFCA5A5),
                                      fontSize: 8,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                ],
                              ),
                            );
                          },
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],

            // Outliers List Header
            const Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'IP BEHAVIORAL SCANS',
                  style: TextStyle(
                    color: Colors.white,
                    fontSize: 14,
                    fontWeight: FontWeight.bold,
                    letterSpacing: 0.5,
                  ),
                ),
                Text(
                  'Expand cards to examine features',
                  style: TextStyle(
                    color: Color(0xFF64748B),
                    fontSize: 11,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            
            // Anomalies List View
            if (provider.anomaliesList.isEmpty)
              Container(
                height: 160,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: const Color(0xFF1E293B).withOpacity(0.3),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: const Color(0xFF334155)),
                ),
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    const Icon(Icons.shield_outlined, color: Color(0xFF64748B), size: 36),
                    const SizedBox(height: 12),
                    Text(
                      'No security profiles analyzed yet',
                      style: theme.textTheme.bodyMedium?.copyWith(
                        color: const Color(0xFF64748B),
                      ),
                    ),
                  ],
                ),
              )
            else
              ListView.builder(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                itemCount: sortedAnomalies.length,
                itemBuilder: (context, index) {
                  return AnomalyTile(anomaly: sortedAnomalies[index]);
                },
              ),
          ],
        ),
      ),
    );
  }
}
