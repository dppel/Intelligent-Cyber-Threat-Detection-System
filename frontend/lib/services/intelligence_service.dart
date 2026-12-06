import 'dart:convert';
import 'package:http/http.dart' as http;
import 'api_service.dart';

class IntelligenceService {
  // Fetch Behavior Profile Baseline
  static Future<Map<String, dynamic>> fetchBehaviorBaseline(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/baseline/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch behavioral baseline: $e');
    }
  }

  // Fetch Risk Prioritizer prioritizations
  static Future<Map<String, dynamic>> fetchPrioritizedRisk(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/prioritize/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch prioritized risk: $e');
    }
  }

  // Fetch proactive SOC analyst hints
  static Future<Map<String, dynamic>> fetchInvestigationHints(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/hints/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch investigation hints: $e');
    }
  }

  // Fetch natural-language threat narratives
  static Future<Map<String, dynamic>> fetchThreatNarrative(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/narrative/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch threat narrative: $e');
    }
  }

  // Fetch percentage-based SHAP attributions
  static Future<List<dynamic>> fetchShapVisualizer(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/explanations/shap-visualizer/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch SHAP visualizer: $e');
    }
  }

  // Fetch formatted visual SHAP attributions
  static Future<Map<String, dynamic>> fetchFormattedAttributions(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/explanations/format-attributions/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch formatted attributions: $e');
    }
  }

  // Fetch historical explainability trends
  static Future<Map<String, dynamic>> fetchExplainabilityTrends() async {
    final url = Uri.parse('${ApiService.baseUrl}/explanations/trends');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch explainability trends: $e');
    }
  }

  // Fetch relationship correlation matrix
  static Future<Map<String, dynamic>> fetchCorrelationMatrix() async {
    final url = Uri.parse('${ApiService.baseUrl}/analytics/correlation-matrix');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch correlation matrix: $e');
    }
  }

  // Fetch triage prioritized backlog
  static Future<Map<String, dynamic>> fetchTriageBacklog() async {
    final url = Uri.parse('${ApiService.baseUrl}/analytics/triage');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch triage backlog: $e');
    }
  }

  // Fetch proactive security insights
  static Future<List<dynamic>> fetchInsights() async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/insights');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch proactive security insights: $e');
    }
  }

  // Fetch correlated attack campaigns
  static Future<List<dynamic>> fetchCorrelations() async {
    final url = Uri.parse('${ApiService.baseUrl}/intelligence/correlations');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch correlated attack campaigns: $e');
    }
  }
}
