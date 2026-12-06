import 'dart:convert';
import 'package:http/http.dart' as http;
import 'api_service.dart';

class IntelligenceV3Service {
  // 1. Fetch unified host intelligence profile combining fusion, adaptive risk, drift and forecasting
  static Future<Map<String, dynamic>> fetchUnifiedHostIntelligence(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/coordinator/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch unified host intelligence: $e');
    }
  }

  // 2. Fetch multi-source intelligence fusion metrics
  static Future<Map<String, dynamic>> fetchIntelligenceFusion(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/fusion/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch intelligence fusion metrics: $e');
    }
  }

  // 3. Fetch predictive anomaly growth projections for the next 24 hours
  static Future<Map<String, dynamic>> fetchAnomalyGrowthForecast(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/forecasting/anomaly-growth/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch anomaly growth forecasts: $e');
    }
  }

  // 4. Fetch escalation trends and probabilities projections
  static Future<Map<String, dynamic>> fetchEscalationTrendsForecast(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/forecasting/escalation-trends/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch escalation trends projections: $e');
    }
  }

  // 5. Fetch high-level analytics governance summary
  static Future<Map<String, dynamic>> fetchGovernanceMetadata() async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/metadata');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch governance metadata: $e');
    }
  }

  // 6. Fetch model registry traceability versions logs
  static Future<List<dynamic>> fetchModelTraceability() async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/traceability');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch model versions traceability: $e');
    }
  }

  // 7. Fetch hyperparameters and feature layouts of the active threat classifier model
  static Future<Map<String, dynamic>> fetchActiveModelTrace() async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/traceability/active');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch active model trace parameters: $e');
    }
  }

  // 8. Audits an active host's SHAP attributions against system-wide bounds
  static Future<Map<String, dynamic>> fetchExplanationAudit(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/audit/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch explanation compliance audit: $e');
    }
  }

  // 9. Fetch archived compliance log entries of historical SHAP feature attributions
  static Future<List<dynamic>> fetchAuditTrail() async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/audit-trail');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch explanation audit trail: $e');
    }
  }

  // 10. Fetch computed SHAP attributions utilizing the backend in-memory caching layers
  static Future<Map<String, dynamic>> fetchAdvancedShap(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/shap/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch advanced SHAP attributions: $e');
    }
  }

  // 11. Fetch active orchestrator system notification history
  static Future<List<dynamic>> fetchGovernanceNotifications() async {
    final url = Uri.parse('${ApiService.baseUrl}/governance/notifications');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch governance notification log: $e');
    }
  }
}
