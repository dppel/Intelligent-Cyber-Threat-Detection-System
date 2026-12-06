import 'dart:convert';
import 'package:http/http.dart' as http;
import '../models/analytics_model.dart';
import '../models/threat_model.dart';
import '../models/report_model.dart';
import 'api_service.dart';

class AnalyticsService {
  // Fetch unified system analytical summaries from /analytics/
  static Future<AnalyticsModel> fetchSummary() async {
    final url = Uri.parse('${ApiService.baseUrl}/analytics/');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        final decoded = json.decode(response.body) as Map<String, dynamic>;
        return AnalyticsModel.fromJson(decoded);
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch analytics summary telemetry: $e');
    }
  }

  // Fetch complete dynamic host rankings from /threats/
  static Future<List<ThreatModel>> fetchThreats({String? riskTier}) async {
    String query = '';
    if (riskTier != null && riskTier.isNotEmpty && riskTier != 'All') {
      query = '?risk_tier=$riskTier';
    }
    final url = Uri.parse('${ApiService.baseUrl}/threats/$query');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        final List<dynamic> decodedList = json.decode(response.body);
        return decodedList
            .map((item) => ThreatModel.fromJson(item as Map<String, dynamic>))
            .toList();
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to query dynamic prioritized threat rankings: $e');
    }
  }

  // Fetch report records catalogue from /reports/
  static Future<List<ReportModel>> fetchReportsCatalog() async {
    final url = Uri.parse('${ApiService.baseUrl}/reports/');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        final List<dynamic> decodedList = json.decode(response.body);
        return decodedList
            .map((item) => ReportModel.fromJson(item as Map<String, dynamic>))
            .toList();
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to generate flat reports catalog list: $e');
    }
  }

  // Fetch flat report raw content from /reports/download/{filename}
  static Future<String> downloadReportText(String filename) async {
    final url = Uri.parse('${ApiService.baseUrl}/reports/download/$filename');
    try {
      final response = await http.get(url);
      if (response.statusCode == 200) {
        return response.body;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to retrieve flat report details: $e');
    }
  }

  // Fetch active quarantined IP addresses from /mitigation/active
  static Future<List<String>> fetchActiveQuarantines() async {
    final url = Uri.parse('${ApiService.baseUrl}/mitigation/active');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        final List<dynamic> decodedList = json.decode(response.body);
        return decodedList
            .map((item) => (item as Map<String, dynamic>)['source_ip'] as String)
            .toList();
      } else {
        throw Exception('Failed to fetch active quarantines: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch active quarantines: $e');
    }
  }

  // Manually quarantines a host IP via /mitigation/quarantine
  static Future<void> quarantineHost(String ip, String reason) async {
    final url = Uri.parse('${ApiService.baseUrl}/mitigation/quarantine');
    try {
      final response = await http.post(
        url,
        headers: ApiService.headers,
        body: json.encode({'source_ip': ip, 'reason': reason}),
      );
      if (response.statusCode != 200) {
        throw Exception('Failed to quarantine host: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to quarantine host $ip: $e');
    }
  }

  // Manually releases a host IP via /mitigation/release
  static Future<void> releaseHost(String ip) async {
    final url = Uri.parse('${ApiService.baseUrl}/mitigation/release');
    try {
      final response = await http.post(
        url,
        headers: ApiService.headers,
        body: json.encode({'source_ip': ip}),
      );
      if (response.statusCode != 200) {
        throw Exception('Failed to release host: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to release host $ip: $e');
    }
  }
}
