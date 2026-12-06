import 'dart:convert';
import 'package:http/http.dart' as http;
import 'api_service.dart';

class MonitoringService {
  // Fetch operational telemetry from /metrics
  static Future<Map<String, dynamic>> fetchMetrics() async {
    final url = Uri.parse('${ApiService.baseUrl}/metrics');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch operational metrics: $e');
    }
  }

  // Fetch performance diagnostics from /system/performance
  static Future<Map<String, dynamic>> fetchPerformance() async {
    final url = Uri.parse('${ApiService.baseUrl}/system/performance');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch performance diagnostics: $e');
    }
  }

  // Fetch ML model registration registry history from /mlops/models
  static Future<List<dynamic>> fetchModels() async {
    final url = Uri.parse('${ApiService.baseUrl}/mlops/models');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch registered models: $e');
    }
  }

  // Fetch platform audit logs from /audit/logs
  static Future<List<dynamic>> fetchAuditLogs({int limit = 50}) async {
    final url = Uri.parse('${ApiService.baseUrl}/audit/logs?limit=$limit');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch audit logs: $e');
    }
  }
}
