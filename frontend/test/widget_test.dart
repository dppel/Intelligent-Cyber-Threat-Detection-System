import 'package:flutter_test/flutter_test.dart';
import 'package:cyber_threat_dashboard/main.dart';

void main() {
  testWidgets('Smoke test for dashboard shell', (WidgetTester tester) async {
    // Build our app and trigger a frame.
    await tester.pumpWidget(const CyberThreatApp());

    // Verify that our main navigation shell mounts without crash
    expect(find.byType(CyberThreatApp), findsOneWidget);
  });
}
