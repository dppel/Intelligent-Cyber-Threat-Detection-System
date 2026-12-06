import 'dart:convert';
import 'package:http/http.dart' as http;
import 'api_service.dart';

class InvestigationService {
  // Fetch incidents catalog
  static Future<List<dynamic>> fetchIncidents({String? status, String? severity, String? sourceIp}) async {
    var urlStr = '${ApiService.baseUrl}/investigation/incidents?';
    if (status != null) urlStr += 'status=$status&';
    if (severity != null) urlStr += 'severity=$severity&';
    if (sourceIp != null) urlStr += 'source_ip=$sourceIp&';
    
    final url = Uri.parse(urlStr);
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to query incidents catalog: $e');
    }
  }

  // Fetch specific incident details including timelines and forensics
  static Future<Map<String, dynamic>> fetchIncidentDetails(int id) async {
    final url = Uri.parse('${ApiService.baseUrl}/investigation/incidents/$id');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch incident details: $e');
    }
  }

  // Create manual incident ticket
  static Future<Map<String, dynamic>> createIncident(String sourceIp, String severity, String description) async {
    final url = Uri.parse('${ApiService.baseUrl}/investigation/incidents');
    final body = json.encode({
      'source_ip': sourceIp,
      'severity': severity,
      'description': description
    });
    try {
      final response = await http.post(url, headers: ApiService.headers, body: body);
      if (response.statusCode == 201) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to create manual incident: $e');
    }
  }

  // Update lifecycle status (Open, Investigating, Resolved)
  static Future<Map<String, dynamic>> updateStatus(int id, String status) async {
    final url = Uri.parse('${ApiService.baseUrl}/investigation/incidents/$id/status');
    final body = json.encode({'status': status});
    try {
      final response = await http.put(url, headers: ApiService.headers, body: body);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to update incident status: $e');
    }
  }

  // Append analyst comment notes
  static Future<Map<String, dynamic>> addNote(int id, String author, String note) async {
    final url = Uri.parse('${ApiService.baseUrl}/investigation/incidents/$id/notes');
    final body = json.encode({
      'author': author,
      'note': note
    });
    try {
      final response = await http.post(url, headers: ApiService.headers, body: body);
      if (response.statusCode == 200) {
        return json.decode(response.body) as Map<String, dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to add comment note: $e');
    }
  }

  // Fetch host timeline logs
  static Future<List<dynamic>> fetchTimeline(String sourceIp) async {
    final url = Uri.parse('${ApiService.baseUrl}/investigation/timeline/$sourceIp');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        return json.decode(response.body) as List<dynamic>;
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to fetch host timeline: $e');
    }
  }
}
