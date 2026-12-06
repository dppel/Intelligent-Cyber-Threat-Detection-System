import 'dart:convert';
import 'package:http/http.dart' as http;
import '../models/anomaly_model.dart';
import 'api_service.dart';

class AnomalyService {
  // Fetch live flagged behavioral profiles from /anomalies/
  static Future<List<AnomalyModel>> fetchFlaggedAnomalies() async {
    final url = Uri.parse('${ApiService.baseUrl}/anomalies/');
    try {
      final response = await http.get(url, headers: ApiService.headers);
      if (response.statusCode == 200) {
        final List<dynamic> decodedList = json.decode(response.body);
        return decodedList
            .map((item) => AnomalyModel.fromJson(item as Map<String, dynamic>))
            .toList();
      } else {
        throw Exception('Server returned error status code: ${response.statusCode}');
      }
    } catch (e) {
      throw Exception('Failed to query flagged behavioral anomalies: $e');
    }
  }

  // Trigger Scikit-learn Isolation Forests models retraining from /anomalies/retrain
  static Future<Map<String, dynamic>> triggerRetraining() async {
    final url = Uri.parse('${ApiService.baseUrl}/anomalies/retrain');
    try {
      final response = await http.post(url, headers: ApiService.headers);
      final decoded = json.decode(response.body) as Map<String, dynamic>;
      if (response.statusCode == 200) {
        return decoded;
      } else {
        final detail = decoded['detail'] ?? 'Model retraining failed';
        throw Exception(detail);
      }
    } catch (e) {
      throw Exception('Failed during model retraining pipelines: $e');
    }
  }

  // Upload raw CSV event log bytes via multipart/form-data POST /anomalies/upload
  static Future<String> uploadSecurityLogFile({
    required String logType, // 'auth' or 'network'
    required String filename,
    required List<int> fileBytes,
  }) async {
    final url = Uri.parse('${ApiService.baseUrl}/anomalies/upload');
    try {
      final request = http.MultipartRequest('POST', url);
      
      // Add form field parameters
      request.fields['log_type'] = logType;

      // Add multi-part file bytes
      final multipartFile = http.MultipartFile.fromBytes(
        'file',
        fileBytes,
        filename: filename,
      );
      request.files.add(multipartFile);

      final streamedResponse = await request.send();
      final response = await http.Response.fromStream(streamedResponse);

      final decoded = json.decode(response.body) as Map<String, dynamic>;
      if (response.statusCode == 200) {
        return decoded['message'] ?? 'Logs ingested successfully.';
      } else {
        final detail = decoded['detail'] ?? 'Inconsistent log ingestion format.';
        throw Exception(detail);
      }
    } catch (e) {
      throw Exception('Failed to upload and ingest cybersecurity CSV logs: $e');
    }
  }
}
