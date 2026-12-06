import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/analytics_provider.dart';

class ReportsScreen extends StatelessWidget {
  const ReportsScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final provider = Provider.of<AnalyticsProvider>(context);

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Left Column: Reports List
          Expanded(
            flex: 4,
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  // Title Block
                  Text(
                    'HISTORICAL ARCHIVES',
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: const Color(0xFF10B981),
                      fontWeight: FontWeight.bold,
                      letterSpacing: 1.5,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Compiled Telemetry Reports',
                    style: theme.textTheme.headlineSmall?.copyWith(
                      color: Colors.white,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 20),

                  // Catalog list view
                  if (provider.reportsCatalog.isEmpty)
                    Container(
                      height: 200,
                      alignment: Alignment.center,
                      decoration: BoxDecoration(
                        color: const Color(0xFF1E293B).withOpacity(0.3),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: const Color(0xFF334155)),
                      ),
                      child: Column(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          const Icon(Icons.inventory_2_outlined, color: Color(0xFF64748B), size: 36),
                          const SizedBox(height: 12),
                          Text(
                            'No compiled reports archived in system yet',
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
                      itemCount: provider.reportsCatalog.length,
                      itemBuilder: (context, index) {
                        final report = provider.reportsCatalog[index];
                        final isSelected = provider.activeReportFilename == report.filename;

                        return Container(
                          margin: const EdgeInsets.only(bottom: 10),
                          decoration: BoxDecoration(
                            color: isSelected 
                                ? const Color(0xFF1E293B).withOpacity(0.9) 
                                : const Color(0xFF0F172A).withOpacity(0.5),
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: isSelected 
                                  ? const Color(0xFF10B981).withOpacity(0.8) 
                                  : const Color(0xFF334155),
                              width: isSelected ? 1.5 : 1.0,
                            ),
                          ),
                          child: ListTile(
                            contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                            onTap: () {
                              provider.viewReportContent(report.filename);
                            },
                            leading: Container(
                              padding: const EdgeInsets.all(8),
                              decoration: BoxDecoration(
                                color: const Color(0xFF10B981).withOpacity(0.12),
                                borderRadius: BorderRadius.circular(8),
                              ),
                              child: const Icon(
                                Icons.article_outlined,
                                color: Color(0xFF10B981),
                                size: 20,
                              ),
                            ),
                            title: Text(
                              report.filename,
                              style: const TextStyle(
                                color: Colors.white,
                                fontWeight: FontWeight.bold,
                                fontSize: 14,
                              ),
                            ),
                            subtitle: Padding(
                              padding: const EdgeInsets.only(top: 4),
                              child: Text(
                                'Size: ${report.sizeFormatted}  •  Type: ${report.fileType.toUpperCase()}',
                                style: const TextStyle(color: Color(0xFF64748B), fontSize: 12),
                              ),
                            ),
                            trailing: const Icon(
                              Icons.arrow_forward_ios_outlined,
                              color: Color(0xFF64748B),
                              size: 14,
                            ),
                          ),
                        );
                      },
                    ),
                ],
              ),
            ),
          ),
          
          // Right Column: Report Full-Text Reader
          if (MediaQuery.of(context).size.width > 900)
            Expanded(
              flex: 4,
              child: _buildReportReader(context, provider),
            ),
        ],
      ),
      // Floating diagnostic reader for mobile devices
      floatingActionButton: (MediaQuery.of(context).size.width <= 900 && provider.activeReportFilename != null)
          ? FloatingActionButton.extended(
              onPressed: () {
                showModalBottomSheet(
                  context: context,
                  backgroundColor: const Color(0xFF0F172A),
                  isScrollControlled: true,
                  shape: const RoundedRectangleBorder(
                    borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
                  ),
                  builder: (context) => Container(
                    padding: const EdgeInsets.only(top: 10),
                    height: MediaQuery.of(context).size.height * 0.85,
                    child: _buildReportReader(context, provider, inModal: true),
                  ),
                );
              },
              backgroundColor: const Color(0xFF10B981),
              icon: const Icon(Icons.menu_book_outlined),
              label: const Text('READ REPORT CONTENT'),
            )
          : null,
    );
  }

  Widget _buildReportReader(
    BuildContext context, 
    AnalyticsProvider provider, 
    {bool inModal = false}
  ) {
    final theme = Theme.of(context);

    if (provider.activeReportFilename == null) {
      return Container(
        margin: const EdgeInsets.all(20),
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: const Color(0xFF1E293B).withOpacity(0.3),
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: const Color(0xFF334155)),
        ),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            const Icon(Icons.menu_book_outlined, color: Color(0xFF64748B), size: 40),
            const SizedBox(height: 12),
            Text(
              'Select an archived report from left\nto initialize analytical text reader',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodyMedium?.copyWith(
                color: const Color(0xFF64748B),
              ),
            ),
          ],
        ),
      );
    }

    return Container(
      margin: inModal ? EdgeInsets.zero : const EdgeInsets.all(20),
      padding: const EdgeInsets.all(20),
      height: double.infinity,
      decoration: BoxDecoration(
        color: const Color(0xFF1E293B).withOpacity(inModal ? 1.0 : 0.5),
        borderRadius: inModal ? const BorderRadius.vertical(top: Radius.circular(20)) : BorderRadius.circular(16),
        border: inModal ? null : Border.all(color: const Color(0xFF334155)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Reader Header Controls
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  const Icon(Icons.description_outlined, color: Color(0xFF10B981), size: 16),
                  const SizedBox(width: 8),
                  Text(
                    'REPORT COMPILER CORE',
                    style: TextStyle(
                      color: const Color(0xFF10B981).withOpacity(0.8),
                      fontSize: 10,
                      fontWeight: FontWeight.bold,
                      letterSpacing: 1.0,
                    ),
                  ),
                ],
              ),
              Row(
                children: [
                  // Download/print shortcuts
                  IconButton(
                    icon: const Icon(Icons.print_outlined, color: Color(0xFF64748B), size: 18),
                    tooltip: 'Print Report',
                    onPressed: () => _showDialog(context, 'Printing', 'Spooling document to printer...'),
                  ),
                  IconButton(
                    icon: const Icon(Icons.download_for_offline_outlined, color: Color(0xFF64748B), size: 18),
                    tooltip: 'Download Log File',
                    onPressed: () => _showDialog(context, 'Downloading', 'Downloading local raw text log...'),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close, color: Color(0xFF64748B), size: 18),
                    onPressed: () {
                      provider.closeReportReader();
                      if (inModal) Navigator.of(context).pop();
                    },
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(height: 12),
          
          Text(
            provider.activeReportFilename!,
            style: const TextStyle(
              color: Colors.white,
              fontWeight: FontWeight.w800,
              fontSize: 16,
            ),
          ),
          const SizedBox(height: 12),
          const Divider(color: Color(0xFF334155), height: 1),
          const SizedBox(height: 16),

          // Scrollable full text viewport
          Expanded(
            child: provider.isLoading
                ? const Center(
                    child: CircularProgressIndicator(color: Color(0xFF10B981)),
                  )
                : Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: const Color(0xFF0F172A).withOpacity(0.8),
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: const Color(0xFF334155)),
                    ),
                    child: SingleChildScrollView(
                      child: Text(
                        provider.activeReportText ?? 'No telemetry compiled in this text segment.',
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          color: Color(0xFFCBD5E1),
                          fontSize: 12,
                          height: 1.5,
                        ),
                      ),
                    ),
                  ),
          ),
        ],
      ),
    );
  }

  void _showDialog(BuildContext context, String action, String text) {
    showDialog(
      context: context,
      builder: (context) {
        return AlertDialog(
          backgroundColor: const Color(0xFF0F172A),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          title: Row(
            children: [
              const Icon(Icons.check_circle_outline, color: Color(0xFF10B981)),
              const SizedBox(width: 10),
              Text(action, style: const TextStyle(color: Colors.white)),
            ],
          ),
          content: Text(text, style: const TextStyle(color: Color(0xFF94A3B8))),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('OK', style: TextStyle(color: Color(0xFF3B82F6))),
            ),
          ],
        );
      },
    );
  }
}
