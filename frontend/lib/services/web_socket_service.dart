// ==============================================================================
// WebSocketService: Platform-Agnostic Reactive Telemetry Client
// ==============================================================================

import 'dart:async';
import 'dart:convert';
import 'package:web_socket_channel/web_socket_channel.dart';
import 'api_service.dart';

class WebSocketService {
  final String channelName;
  WebSocketChannel? _channel;
  final StreamController<Map<String, dynamic>> _streamController = StreamController<Map<String, dynamic>>.broadcast();
  bool _isConnecting = false;
  bool _shouldReconnect = true;
  int _reconnectDelaySeconds = 1;
  Timer? _reconnectTimer;

  WebSocketService({required this.channelName});

  /// Exposes the real-time stream of parsed JSON threat telemetry
  Stream<Map<String, dynamic>> get stream => _streamController.stream;

  /// Establishes the WebSocket connection with exponential reconnection backoff
  void connect() {
    if (_isConnecting || _channel != null) return;
    _isConnecting = true;
    _shouldReconnect = true;

    // Resolve base WS URL from primary API endpoint
    final String baseWsUrl = ApiService.baseUrl.replaceFirst('http', 'ws');
    final String wsUrl = '$baseWsUrl/ws/$channelName';

    print('[WebSocket] Connecting to: $wsUrl');
    
    try {
      _channel = WebSocketChannel.connect(Uri.parse(wsUrl));
      _isConnecting = false;
      _reconnectDelaySeconds = 1; // Reset backoff duration upon attempt initiation

      _channel!.stream.listen(
        (message) {
          try {
            // Handle raw keepalive pings/pongs
            if (message == "pong") {
              print('[WebSocket] Keepalive pong received.');
              return;
            }
            
            final Map<String, dynamic> data = jsonDecode(message as String);
            _streamController.add(data);
          } catch (e) {
            print('[WebSocket] Message parsing error: $e');
          }
        },
        onError: (error) {
          print('[WebSocket] Stream runtime error: $error');
          _handleDisconnect();
        },
        onDone: () {
          print('[WebSocket] Channel connection terminated by remote host.');
          _handleDisconnect();
        },
      );
    } catch (e) {
      print('[WebSocket] Connection failed to establish: $e');
      _isConnecting = false;
      _handleDisconnect();
    }
  }

  void _handleDisconnect() {
    _channel = null;
    if (!_shouldReconnect) return;

    print('[WebSocket] Connection lost. Attempting reconnection in $_reconnectDelaySeconds seconds...');
    _reconnectTimer?.cancel();
    _reconnectTimer = Timer(Duration(seconds: _reconnectDelaySeconds), () {
      // Exponential backoff progression capped at 30 seconds
      _reconnectDelaySeconds = (_reconnectDelaySeconds * 2).clamp(1, 30);
      connect();
    });
  }

  /// Closes the current WebSocket connection and stops reconnecting
  void disconnect() {
    print('[WebSocket] Shutting down channel: $channelName');
    _shouldReconnect = false;
    _reconnectTimer?.cancel();
    _channel?.sink.close();
    _channel = null;
  }

  /// Clean teardown of internal stream controllers
  void dispose() {
    disconnect();
    _streamController.close();
  }
}
