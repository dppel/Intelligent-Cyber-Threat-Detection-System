import 'dart:io' show Platform;
import 'package:flutter/foundation.dart' show kIsWeb;

class ApiService {
  // Primary compile-time define, defaults to empty
  static const String _envApiUrl = String.fromEnvironment('API_URL');

  // Dynamically resolve base URL depending on compilation target (Web vs Emulator vs Device)
  static String get baseUrl {
    if (_envApiUrl.isNotEmpty) {
      return _envApiUrl;
    }
    if (kIsWeb) {
      // Browser running locally uses standard localhost REST mapping
      return 'http://127.0.0.1:8000';
    } else {
      try {
        if (Platform.isAndroid) {
          // Android Emulator routes to host computer using the 10.0.2.2 gateway
          return 'http://10.0.2.2:8000';
        }
      } catch (_) {
        // Platform checks throw on Web if not guarded, handled cleanly here
      }
      return 'http://127.0.0.1:8000';
    }
  }

  // Common request headers
  static Map<String, String> get headers => {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      };
}
