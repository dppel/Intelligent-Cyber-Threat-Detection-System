import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import 'package:google_fonts/google_fonts.dart';

import 'providers/analytics_provider.dart';
import 'screens/dashboard_screen.dart';
import 'screens/anomalies_screen.dart';
import 'screens/threats_screen.dart';
import 'screens/reports_screen.dart';
import 'screens/monitoring_screen.dart';
import 'screens/investigation_screen.dart';
import 'screens/forensic_screen.dart';
import 'screens/executive_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    ChangeNotifierProvider(
      create: (_) => AnalyticsProvider()..loadDashboardData(),
      child: const CyberThreatApp(),
    ),
  );
}

class CyberThreatApp extends StatelessWidget {
  const CyberThreatApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Intelligent Cyber Threat System',
      debugShowCheckedModeBanner: false,
      themeMode: ThemeMode.dark,
      darkTheme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: const Color(0xFF090D16),
        primaryColor: const Color(0xFF3B82F6),
        colorScheme: const ColorScheme.dark(
          primary: Color(0xFF3B82F6),
          secondary: Color(0xFF8B5CF6),
          surface: Color(0xFF131B2E),
          error: Color(0xFFEF4444),
        ),
        textTheme: GoogleFonts.outfitTextTheme(ThemeData.dark().textTheme).copyWith(
          displayMedium: GoogleFonts.orbitron(
            textStyle: ThemeData.dark().textTheme.displayMedium,
            fontWeight: FontWeight.bold,
            color: Colors.white,
          ),
          titleLarge: GoogleFonts.orbitron(
            textStyle: ThemeData.dark().textTheme.titleLarge,
            fontWeight: FontWeight.bold,
            color: Colors.white,
          ),
          headlineSmall: GoogleFonts.orbitron(
            textStyle: ThemeData.dark().textTheme.headlineSmall,
            fontWeight: FontWeight.bold,
            color: Colors.white,
            letterSpacing: 0.5,
          ),
        ),
        useMaterial3: true,
      ),
      home: const MainNavigationShell(),
    );
  }
}

class MainNavigationShell extends StatefulWidget {
  const MainNavigationShell({super.key});

  @override
  State<MainNavigationShell> createState() => _MainNavigationShellState();
}

class _MainNavigationShellState extends State<MainNavigationShell> {
  int _currentIndex = 0;

  // The eight sub-screens matching dashboard navigation
  final List<Widget> _screens = const [
    DashboardScreen(),
    AnomaliesScreen(),
    ThreatsScreen(),
    ReportsScreen(),
    MonitoringScreen(),
    InvestigationScreen(),
    ForensicScreen(),
    ExecutiveScreen(),
  ];

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isWideScreen = MediaQuery.of(context).size.width > 900;
    final provider = Provider.of<AnalyticsProvider>(context);

    return Scaffold(
      // Responsive layout structure
      body: Row(
        children: [
          // Sidebar Panel for wider screens (desktop/web)
          if (isWideScreen) ...[
            _buildSideNavigationRail(context),
            const VerticalDivider(width: 1, color: Color(0xFF1E293B)),
          ],
          
          // Main Body Screen Viewport
          Expanded(
            child: Stack(
              children: [
                // Glowing aesthetic background accents
                Positioned(
                  top: -120,
                  right: -120,
                  child: Container(
                    width: 380,
                    height: 380,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      boxShadow: [
                        BoxShadow(
                          color: const Color(0xFF3B82F6).withOpacity(0.06),
                          blurRadius: 100,
                          spreadRadius: 50,
                        ),
                      ],
                    ),
                  ),
                ),
                Positioned(
                  bottom: -150,
                  left: -150,
                  child: Container(
                    width: 450,
                    height: 450,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      boxShadow: [
                        BoxShadow(
                          color: const Color(0xFF8B5CF6).withOpacity(0.05),
                          blurRadius: 120,
                          spreadRadius: 60,
                        ),
                      ],
                    ),
                  ),
                ),
                
                // Actual interactive screens
                SafeArea(
                  child: provider.isLoading && provider.analyticsData.totalSuspiciousEvents == 0
                      ? const Center(
                          child: Column(
                            mainAxisAlignment: MainAxisAlignment.center,
                            children: [
                              CircularProgressIndicator(color: Color(0xFF3B82F6), strokeWidth: 3),
                              SizedBox(height: 16),
                              Text(
                                'SYNCHRONIZING SOC SYSTEMS...',
                                style: TextStyle(
                                  color: Color(0xFF64748B),
                                  fontSize: 11,
                                  fontWeight: FontWeight.bold,
                                  letterSpacing: 1.0,
                                ),
                              ),
                            ],
                          ),
                        )
                      : IndexedStack(
                          index: _currentIndex,
                          children: _screens,
                        ),
                ),
              ],
            ),
          ),
        ],
      ),
      
      // Bottom Navigation bar for mobile layout screens
      bottomNavigationBar: !isWideScreen
          ? Container(
              decoration: const BoxDecoration(
                border: Border(top: BorderSide(color: Color(0xFF1E293B), width: 1)),
              ),
              child: BottomNavigationBar(
                currentIndex: _currentIndex,
                onTap: (index) {
                  setState(() {
                    _currentIndex = index;
                  });
                },
                backgroundColor: const Color(0xFF0D1527),
                selectedItemColor: const Color(0xFF3B82F6),
                unselectedItemColor: const Color(0xFF475569),
                selectedLabelStyle: const TextStyle(fontWeight: FontWeight.bold, fontSize: 10),
                unselectedLabelStyle: const TextStyle(fontSize: 10),
                type: BottomNavigationBarType.fixed,
                elevation: 0,
                items: const [
                  BottomNavigationBarItem(
                    icon: Icon(Icons.dashboard_outlined),
                    activeIcon: Icon(Icons.dashboard),
                    label: 'DASHBOARD',
                  ),
                  BottomNavigationBarItem(
                    icon: Icon(Icons.psychology_outlined),
                    activeIcon: Icon(Icons.psychology),
                    label: 'ANOMALIES',
                  ),
                  BottomNavigationBarItem(
                    icon: Icon(Icons.gpp_maybe_outlined),
                    activeIcon: Icon(Icons.gpp_maybe),
                    label: 'THREATS',
                  ),
                  BottomNavigationBarItem(
                    icon: Icon(Icons.inventory_2_outlined),
                    activeIcon: Icon(Icons.inventory_2),
                    label: 'REPORTS',
                  ),
                  BottomNavigationBarItem(
                    icon: Icon(Icons.analytics_outlined),
                    activeIcon: Icon(Icons.analytics),
                    label: 'MLOPS',
                  ),
                ],
              ),
            )
          : null,
    );
  }

  Widget _buildSideNavigationRail(BuildContext context) {
    final theme = Theme.of(context);
    final provider = Provider.of<AnalyticsProvider>(context);

    return Container(
      width: 250,
      color: const Color(0xFF0D1527),
      padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Logo Block
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  gradient: const LinearGradient(
                    colors: [Color(0xFF3B82F6), Color(0xFF8B5CF6)],
                  ),
                  borderRadius: BorderRadius.circular(10),
                  boxShadow: [
                    BoxShadow(
                      color: const Color(0xFF3B82F6).withOpacity(0.3),
                      blurRadius: 8,
                      spreadRadius: 1,
                    ),
                  ],
                ),
                child: const Icon(
                  Icons.shield,
                  color: Colors.white,
                  size: 20,
                ),
              ),
              const SizedBox(width: 12),
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'CYBER-THREAT',
                    style: GoogleFonts.orbitron(
                      textStyle: const TextStyle(
                        color: Colors.white,
                        fontWeight: FontWeight.bold,
                        fontSize: 14,
                        letterSpacing: 0.5,
                      ),
                    ),
                  ),
                  const Text(
                    'INTELLIGENCE ENGINE',
                    style: TextStyle(
                      color: Color(0xFF64748B),
                      fontSize: 8,
                      fontWeight: FontWeight.bold,
                      letterSpacing: 0.8,
                    ),
                  ),
                ],
              ),
            ],
          ),
          const SizedBox(height: 40),
          
          // Navigation Drawer Menu Titles
          const Padding(
            padding: EdgeInsets.only(left: 8.0, bottom: 8.0),
            child: Text(
              'ANALYTICS SYSTEM',
              style: TextStyle(
                color: Color(0xFF475569),
                fontSize: 9,
                fontWeight: FontWeight.bold,
                letterSpacing: 1.2,
              ),
            ),
          ),

          _buildNavItem(
            index: 0,
            icon: Icons.dashboard_outlined,
            activeIcon: Icons.dashboard,
            label: 'SOC Dashboard',
          ),
          _buildNavItem(
            index: 1,
            icon: Icons.psychology_outlined,
            activeIcon: Icons.psychology,
            label: 'Anomaly Pipeline',
          ),
          _buildNavItem(
            index: 2,
            icon: Icons.gpp_maybe_outlined,
            activeIcon: Icons.gpp_maybe,
            label: 'Threat Rankings',
          ),
          _buildNavItem(
            index: 3,
            icon: Icons.inventory_2_outlined,
            activeIcon: Icons.inventory_2,
            label: 'Reports Catalog',
          ),
          _buildNavItem(
            index: 4,
            icon: Icons.analytics_outlined,
            activeIcon: Icons.analytics,
            label: 'Platform MLOps',
          ),
          _buildNavItem(
            index: 5,
            icon: Icons.assignment_outlined,
            activeIcon: Icons.assignment,
            label: 'Incident Cases',
          ),
          _buildNavItem(
            index: 6,
            icon: Icons.group_work_outlined,
            activeIcon: Icons.group_work,
            label: 'Forensic Sequences',
          ),
          _buildNavItem(
            index: 7,
            icon: Icons.picture_as_pdf_outlined,
            activeIcon: Icons.picture_as_pdf,
            label: 'Executive Reports',
          ),
          
          const Spacer(),

          // Database synchronization logs indicator
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: const Color(0xFF131B2E),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: const Color(0xFF1E293B)),
            ),
            child: Row(
              children: [
                GestureDetector(
                  onTap: () => provider.loadDashboardData(),
                  child: AnimatedRotation(
                    turns: provider.isLoading ? 5.0 : 0.0,
                    duration: const Duration(seconds: 10),
                    child: Icon(
                      Icons.sync,
                      color: provider.isLoading ? const Color(0xFF3B82F6) : const Color(0xFF64748B),
                      size: 16,
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Text(
                        'SOC Sync Server',
                        style: TextStyle(
                          color: Colors.white70,
                          fontSize: 10,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        provider.isLoading ? 'Refreshing feeds...' : 'Connected locally',
                        style: const TextStyle(
                          color: Color(0xFF475569),
                          fontSize: 9,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildNavItem({
    required int index,
    required IconData icon,
    required IconData activeIcon,
    required String label,
  }) {
    final isSelected = _currentIndex == index;
    final accentColor = index == 0 
        ? const Color(0xFF3B82F6) 
        : (index == 1 
            ? const Color(0xFF8B5CF6) 
            : (index == 2 
                ? const Color(0xFFEF4444) 
                : (index == 3 
                    ? const Color(0xFF10B981) 
                    : (index == 4 
                        ? const Color(0xFF06B6D4) 
                        : (index == 5 
                            ? const Color(0xFFEC4899) 
                            : (index == 6 
                                ? const Color(0xFFF59E0B) 
                                : const Color(0xFFEF4444)))))));

    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      child: InkWell(
        onTap: () {
          setState(() {
            _currentIndex = index;
          });
        },
        borderRadius: BorderRadius.circular(10),
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 200),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          decoration: BoxDecoration(
            color: isSelected ? accentColor.withOpacity(0.08) : Colors.transparent,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: isSelected ? accentColor.withOpacity(0.3) : Colors.transparent,
              width: 1,
            ),
          ),
          child: Row(
            children: [
              Icon(
                isSelected ? activeIcon : icon,
                color: isSelected ? accentColor : const Color(0xFF64748B),
                size: 20,
              ),
              const SizedBox(width: 14),
              Text(
                label,
                style: TextStyle(
                  color: isSelected ? Colors.white : const Color(0xFF94A3B8),
                  fontSize: 13,
                  fontWeight: isSelected ? FontWeight.bold : FontWeight.w500,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
