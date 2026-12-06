class ReportModel {
  final String filename;
  final int sizeBytes;
  final String generatedAt;
  final String fileType; // 'txt', 'csv', 'png', etc.

  ReportModel({
    required this.filename,
    required this.sizeBytes,
    required this.generatedAt,
    required this.fileType,
  });

  factory ReportModel.fromJson(Map<String, dynamic> json) {
    return ReportModel(
      filename: json['filename'] as String? ?? 'Unknown',
      sizeBytes: json['size_bytes'] as int? ?? 0,
      generatedAt: json['generated_at'] as String? ?? '',
      fileType: json['file_type'] as String? ?? 'txt',
    );
  }

  String get sizeFormatted {
    if (sizeBytes < 1024) return '$sizeBytes B';
    if (sizeBytes < 1024 * 1024) return '${(sizeBytes / 1024).toStringAsFixed(1)} KB';
    return '${(sizeBytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
}
