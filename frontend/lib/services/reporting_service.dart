import 'dart:convert';
import 'package:http/http.dart' as http;
import 'api_service.dart';

class ReportingService {
  // Triggers background compilation of an executive PDF/HTML report
  static Future<Map<String, dynamic>> generateExecutiveReport() async {
    final url = Uri.parse('${ApiService.baseUrl}/reports/generate/executive');
    try {
      final response = await http.post(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to generate executive PDF report: $e');
    }
  }

  // Returns download address for compiled reports
  static String getDownloadUrl(String filename) {
    return '${ApiService.baseUrl}/reports/download/$filename';
  }

  // Returns CSV endpoint URL for timeline logs
  static String getCSVExportUrl(String sourceIp) {
    return '${ApiService.baseUrl}/reports/export/csv/$sourceIp';
  }

  // Returns JSON endpoint URL for timeline logs
  static String getJSONExportUrl(String sourceIp) {
    return '${ApiService.baseUrl}/reports/export/json/$sourceIp';
  }
}
