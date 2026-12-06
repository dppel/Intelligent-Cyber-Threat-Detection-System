import 'dart:convert';
import 'package:http/http.dart' as http;
import 'api_service.dart';

class IntelligenceV2Service {
  // 1. Fetch contextual reasoning narrative
  static Future<Map<String, dynamic>> fetchContextualReasoning(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/contextual/reasoning/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch contextual reasoning: $e');
    }
  }

  // 2. Fetch explainable operational recommendations action list
  static Future<List<dynamic>> fetchOperationalRecommendations(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/contextual/recommendations/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch operational recommendations: $e');
    }
  }

  // 3. Fetch executive organization-wide risk summary index and status levels
  static Future<Map<String, dynamic>> fetchStrategicRiskSummary() async {
    final url = Uri.parse('${ApiService.baseUrl}/strategic/risk-summary');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch strategic risk summary: $e');
    }
  }

  // 4. Fetch risk index trend curves forecasting projections
  static Future<List<dynamic>> fetchStrategicForecasting() async {
    final url = Uri.parse('${ApiService.baseUrl}/strategic/forecasting');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch strategic forecasting trends: $e');
    }
  }

  // 5. Fetch modular playbook automation steps and enriched context details
  static Future<Map<String, dynamic>> fetchPlaybookWorkflow(int incidentId) async {
    final url = Uri.parse('${ApiService.baseUrl}/workflows/playbook/$incidentId');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch playbook workflow: $e');
    }
  }

  // 6. Fetch prioritized case investigation queue recommendations
  static Future<List<dynamic>> fetchTriageRecommendations() async {
    final url = Uri.parse('${ApiService.baseUrl}/workflows/triage-recommendations');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch triage recommendations: $e');
    }
  }

  // 7. Fetch ingestion pipeline background thread pool and scheduler status metrics
  static Future<Map<String, dynamic>> fetchOrchestrationStatus() async {
    final url = Uri.parse('${ApiService.baseUrl}/orchestration/status');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch orchestrator telemetry: $e');
    }
  }

  // 8. Manually trigger log events dynamic route injections
  static Future<Map<String, dynamic>> triggerPipelineEvent(Map<String, dynamic> eventData) async {
    final url = Uri.parse('${ApiService.baseUrl}/orchestration/pipeline/trigger');
    try {
      final response = await http.post(
        url,
        headers: ApiService.headers,
        body: json.encode(eventData),
      );
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to trigger pipeline ingestion event: $e');
    }
  }

  // 9. Fetch historical feature drivers logs Globally
  static Future<List<dynamic>> fetchGlobalExplanationsHistoryLog() async {
    final url = Uri.parse('${ApiService.baseUrl}/explanations/history-log');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch explanations history log: $e');
    }
  }

  // 10. Fetch chronological local SHAP impact progression for an IP
  static Future<List<dynamic>> fetchTemporalAttributions(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/explanations/temporal-attributions/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch temporal SHAP attributions: $e');
    }
  }

  // 11. Fetch environmental bound natural language SHAP explainers for an IP
  static Future<Map<String, dynamic>> fetchContextualExplainers(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/explanations/contextual-explainers/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch contextual explanations: $e');
    }
  }
}
