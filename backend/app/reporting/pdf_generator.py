import os
import logging
from typing import Dict, Any, List
from datetime import datetime, timezone

from app.utils.logging_config import logger

class PDFGenerator:
    """Compiles operational logs and statistics into professional, C-level executive reports (PDF / print HTML)."""

    @staticmethod
    def generate_executive_report(kpis: Dict[str, Any], incidents: List[Dict[str, Any]], output_dir: str) -> str:
        """
        Synthesizes a dual-tier report asset. Attempts to compile a binary PDF using reportlab, 
        and automatically falls back to an elegant, standalone print-ready HTML cyber-report if reportlab is absent.
        """
        os.makedirs(output_dir, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        
        # Try compiling ReportLab PDF
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.lib import colors
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            
            filename = f"executive_report_{timestamp}.pdf"
            filepath = os.path.join(output_dir, filename)
            
            # Setup Doc template
            doc = SimpleDocTemplate(
                filepath,
                pagesize=letter,
                rightMargin=36,
                leftMargin=36,
                topMargin=36,
                bottomMargin=36
            )
            
            story = []
            styles = getSampleStyleSheet()
            
            # Custom styled palettes
            title_style = ParagraphStyle(
                'ReportTitle',
                parent=styles['Heading1'],
                fontSize=20,
                textColor=colors.HexColor("#1E3A8A"), # Dark Navy Primary
                spaceAfter=15
            )
            
            h2_style = ParagraphStyle(
                'SectionHeader',
                parent=styles['Heading2'],
                fontSize=14,
                textColor=colors.HexColor("#3B82F6"), # Cyber Blue
                spaceAfter=10,
                spaceBefore=15
            )
            
            body_style = ParagraphStyle(
                'ReportBody',
                parent=styles['Normal'],
                fontSize=10,
                leading=14,
                textColor=colors.HexColor("#334155")
            )

            bold_style = ParagraphStyle(
                'ReportBold',
                parent=body_style,
                fontName='Helvetica-Bold'
            )
            
            # Header
            story.append(Paragraph("CYBER SECURITY INTELLIGENCE EXECUTIVE REPORT", title_style))
            story.append(Paragraph(f"Generated at: {kpis.get('timestamp', '')} | Classification: STRICTLY CONFIDENTIAL", body_style))
            story.append(Spacer(1, 15))
            
            # KPIs Summary Cards (Table Layout)
            story.append(Paragraph("I. Operational SOC Indicators & Recovery Metrics", h2_style))
            kpi_data = [
                [
                    Paragraph("<b>Indicator / KPI</b>", bold_style),
                    Paragraph("<b>Value</b>", bold_style),
                    Paragraph("<b>Target Base</b>", bold_style)
                ],
                [
                    Paragraph("Total Registered Security Incidents", body_style),
                    Paragraph(str(kpis["incidents"]["total"]), body_style),
                    Paragraph("N/A", body_style)
                ],
                [
                    Paragraph("Mitigation Resolution success Ratio", body_style),
                    Paragraph(f"{kpis['incidents']['mitigation_ratio_percentage']:.2f}%", body_style),
                    Paragraph("> 90.00%", body_style)
                ],
                [
                    Paragraph("Mean Time to Mitigate (MTTM)", body_style),
                    Paragraph(f"{kpis['operational_efficiency']['mean_time_to_mitigate_minutes']:.2f} Mins", body_style),
                    Paragraph("< 15.00 Mins", body_style)
                ],
                [
                    Paragraph("Active Threat Profiles Ingested", body_style),
                    Paragraph(str(kpis["host_threat_tiers"]["total_active_threat_profiles"]), body_style),
                    Paragraph("Under Monitor", body_style)
                ]
            ]
            
            kpi_table = Table(kpi_data, colWidths=[200, 150, 150])
            kpi_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#EFF6FF")),
                ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor("#1E40AF")),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('BOTTOMPADDING', (0,0), (-1,0), 6),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('TOPPADDING', (0,0), (-1,-1), 6),
                ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ]))
            story.append(kpi_table)
            story.append(Spacer(1, 15))
            
            # Severity breakdowns
            story.append(Paragraph("II. Incidents Severity Distribution Breakdown", h2_style))
            sev = kpis["incident_severity_breakdown"]
            sev_data = [
                [Paragraph("<b>Severity</b>", bold_style), Paragraph("<b>Active Tickets Count</b>", bold_style)],
                [Paragraph("<font color='red'>Critical Severity</font>", body_style), Paragraph(str(sev.get("critical", 0)), body_style)],
                [Paragraph("<font color='orange'>High Severity</font>", body_style), Paragraph(str(sev.get("high", 0)), body_style)],
                [Paragraph("<font color='yellow'>Medium Severity</font>", body_style), Paragraph(str(sev.get("medium", 0)), body_style)],
                [Paragraph("<font color='green'>Low Severity</font>", body_style), Paragraph(str(sev.get("low", 0)), body_style)]
            ]
            sev_table = Table(sev_data, colWidths=[250, 250])
            sev_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F8FAFC")),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ]))
            story.append(sev_table)
            story.append(Spacer(1, 15))
            
            # Incidents logs
            story.append(Paragraph("III. Active Investigations & Forensic Cases Catalog", h2_style))
            if not incidents:
                story.append(Paragraph("No active security incidents found in the database. Base clean.", body_style))
            else:
                inc_headers = [
                    Paragraph("<b>ID</b>", bold_style),
                    Paragraph("<b>Source IP</b>", bold_style),
                    Paragraph("<b>Severity</b>", bold_style),
                    Paragraph("<b>Status</b>", bold_style),
                    Paragraph("<b>Description</b>", bold_style)
                ]
                inc_rows = [inc_headers]
                for inc in incidents[:10]: # limit to top 10 for layout boundaries
                    inc_rows.append([
                        Paragraph(f"#{inc['id']}", body_style),
                        Paragraph(inc['source_ip'], body_style),
                        Paragraph(inc['severity'], body_style),
                        Paragraph(inc['status'], body_style),
                        Paragraph(inc['description'][:60] + "..." if len(inc['description']) > 60 else inc['description'], body_style)
                    ])
                
                inc_table = Table(inc_rows, colWidths=[40, 100, 60, 80, 220])
                inc_table.setStyle(TableStyle([
                    ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F1F5F9")),
                    ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                    ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
                    ('TOPPADDING', (0,0), (-1,-1), 5),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                ]))
                story.append(inc_table)
                
            doc.build(story)
            logger.info(f"ReportLab PDF compiled successfully at: {filepath}")
            return filepath
            
        except Exception as e:
            logger.warning(f"ReportLab compilation skipped or unavailable ({str(e)}). Generating print-ready HTML cyber-report.")
            
            # HTML cyber report fallback (highly styled standalone cyberpunk document)
            filename = f"executive_report_{timestamp}.html"
            filepath = os.path.join(output_dir, filename)
            
            sev = kpis["incident_severity_breakdown"]
            active_m = kpis["operational_efficiency"]["active_mitigations_count"]
            mttm = kpis["operational_efficiency"]["mean_time_to_mitigate_minutes"]
            ratio = kpis["incidents"]["mitigation_ratio_percentage"]
            
            inc_list_html = ""
            for inc in incidents:
                notes_count = len(inc.get("analyst_notes", []))
                badge_class = f"badge-{inc['severity'].lower()}"
                status_class = f"badge-{inc['status'].lower()}"
                
                inc_list_html += f"""
                <tr>
                    <td class="bold">#{inc['id']}</td>
                    <td>{inc['source_ip']}</td>
                    <td><span class="badge {badge_class}">{inc['severity']}</span></td>
                    <td><span class="badge {status_class}">{inc['status']}</span></td>
                    <td class="description">{inc['description']}</td>
                    <td>{notes_count} notes</td>
                </tr>
                """
                
            if not incidents:
                inc_list_html = "<tr><td colspan='6' class='empty'>No active security incidents found in the database catalog.</td></tr>"

            html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Executive Security Report - {timestamp}</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&family=Orbitron:wght@700&display=swap');
        
        :root {{
            --bg-color: #090D16;
            --surface-color: #131B2E;
            --border-color: #1E293B;
            --primary-color: #3B82F6;
            --secondary-color: #8B5CF6;
            --text-primary: #FFFFFF;
            --text-secondary: #94A3B8;
            --critical-color: #EF4444;
            --high-color: #F59E0B;
            --medium-color: #3B82F6;
            --low-color: #10B981;
        }}

        body {{
            background-color: var(--bg-color);
            color: var(--text-primary);
            font-family: 'Outfit', sans-serif;
            margin: 0;
            padding: 40px;
        }}

        .report-container {{
            max-width: 1000px;
            margin: 0 auto;
            border: 1px solid var(--border-color);
            background-color: var(--surface-color);
            border-radius: 12px;
            padding: 40px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.5);
        }}

        header {{
            border-bottom: 2px solid var(--primary-color);
            padding-bottom: 20px;
            margin-bottom: 30px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}

        h1 {{
            font-family: 'Orbitron', sans-serif;
            font-size: 20px;
            color: var(--text-primary);
            letter-spacing: 1px;
            margin: 0;
        }}

        .meta {{
            font-size: 11px;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        .grid-kpis {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 20px;
            margin-bottom: 30px;
        }}

        .kpi-card {{
            background-color: rgba(9, 13, 22, 0.6);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 16px;
            text-align: center;
        }}

        .kpi-title {{
            font-size: 10px;
            font-weight: bold;
            color: var(--text-secondary);
            text-transform: uppercase;
            margin-bottom: 8px;
            letter-spacing: 1px;
        }}

        .kpi-value {{
            font-family: 'Orbitron', sans-serif;
            font-size: 22px;
            font-weight: bold;
            color: var(--primary-color);
        }}

        .kpi-subtitle {{
            font-size: 10px;
            color: #64748B;
            margin-top: 4px;
        }}

        h2 {{
            font-family: 'Orbitron', sans-serif;
            font-size: 13px;
            color: var(--secondary-color);
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 8px;
            margin-top: 30px;
            margin-bottom: 15px;
            letter-spacing: 0.5px;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 12px;
            margin-top: 15px;
        }}

        th {{
            background-color: rgba(9, 13, 22, 0.4);
            border-bottom: 2px solid var(--border-color);
            color: var(--text-secondary);
            font-weight: bold;
            text-align: left;
            padding: 10px;
        }}

        td {{
            padding: 10px;
            border-bottom: 1px solid var(--border-color);
            color: var(--text-primary);
        }}

        .badge {{
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 9px;
            font-weight: bold;
            text-transform: uppercase;
        }}

        .badge-critical {{ background-color: rgba(239, 68, 68, 0.15); color: var(--critical-color); border: 1px solid rgba(239, 68, 68, 0.3); }}
        .badge-high {{ background-color: rgba(245, 158, 11, 0.15); color: var(--high-color); border: 1px solid rgba(245, 158, 11, 0.3); }}
        .badge-medium {{ background-color: rgba(59, 130, 246, 0.15); color: var(--medium-color); border: 1px solid rgba(59, 130, 246, 0.3); }}
        .badge-low {{ background-color: rgba(16, 185, 129, 0.15); color: var(--low-color); border: 1px solid rgba(16, 185, 129, 0.3); }}
        
        .badge-open {{ background-color: rgba(239, 68, 68, 0.1); color: var(--critical-color); }}
        .badge-investigating {{ background-color: rgba(245, 158, 11, 0.1); color: var(--high-color); }}
        .badge-resolved {{ background-color: rgba(16, 185, 129, 0.1); color: var(--low-color); }}

        .bold {{ font-weight: bold; }}
        .description {{ color: #CBD5E1; }}
        .empty {{ text-align: center; color: #64748B; padding: 24px; }}

        /* Print Layout Override Styles */
        @media print {{
            body {{
                background-color: #FFFFFF;
                color: #000000;
                padding: 0;
            }}
            .report-container {{
                border: none;
                box-shadow: none;
                padding: 0;
                background-color: #FFFFFF;
            }}
            header {{
                border-bottom: 2px solid #000000;
            }}
            h1, h2, th {{
                color: #000000;
            }}
            .kpi-card {{
                border: 1px solid #CCCCCC;
                background-color: #FFFFFF;
            }}
            .kpi-value {{
                color: #000000;
            }}
            td {{
                border-bottom: 1px solid #CCCCCC;
                color: #333333;
            }}
            .badge {{
                border: 1px solid #000000;
                color: #000000;
                background-color: #FFFFFF;
            }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <header>
            <div>
                <h1>CYBER THREAT SYSTEM: EXECUTIVE SECURITY REPORT</h1>
                <div class="meta" style="margin-top: 4px;">STRICTLY CONFIDENTIAL | operational telemetry</div>
            </div>
            <div class="meta" style="text-align: right;">
                Date: {kpis.get('timestamp', '')}<br>
                Risk Status: PROBES OPERATIONAL
            </div>
        </header>

        <div class="grid-kpis">
            <div class="kpi-card">
                <div class="kpi-title">MITIGATION CLOSURE</div>
                <div class="kpi-value">{ratio:.1f}%</div>
                <div class="kpi-subtitle">{kpis['incidents']['resolved']} of {kpis['incidents']['total']} tickets</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-title">MTTM EFFICIENCY</div>
                <div class="kpi-value">{mttm:.1f} M</div>
                <div class="kpi-subtitle">Mean Time to Mitigate</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-title">ACTIVE QUARANTINES</div>
                <div class="kpi-value">{active_m}</div>
                <div class="kpi-subtitle">Active firewall blocks</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-title">TOTAL THREATS</div>
                <div class="kpi-value">{kpis['host_threat_tiers']['total_active_threat_profiles']}</div>
                <div class="kpi-subtitle">Active IPs monitored</div>
            </div>
        </div>

        <h2>I. OPERATIONAL STATUS BREAKDOWN</h2>
        <table>
            <thead>
                <tr>
                    <th>Metric Type</th>
                    <th>Count Category</th>
                    <th>Target Ratio</th>
                </tr>
            </thead>
            <tbody>
                <tr>
                    <td class="bold">Critical Threat Detections</td>
                    <td>{kpis['host_threat_tiers']['critical']} monitored hosts</td>
                    <td>0 hosts (Optimal)</td>
                </tr>
                <tr>
                    <td class="bold">High Risk Threat Profiles</td>
                    <td>{kpis['host_threat_tiers']['high']} monitored hosts</td>
                    <td>&lt; 3 hosts</td>
                </tr>
                <tr>
                    <td class="bold">Medium Risk Threat Profiles</td>
                    <td>{kpis['host_threat_tiers']['medium']} monitored hosts</td>
                    <td>Under Review</td>
                </tr>
            </tbody>
        </table>

        <h2>II. ACTIVE SECURITY INCIDENTS & FORENSIC CASES</h2>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Host Source IP</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Forensic Description</th>
                    <th>Actions</th>
                </tr>
            </thead>
            <tbody>
                {inc_list_html}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html_content)
                
            logger.info(f"Print-ready Cyber-HTML Report compiled successfully at: {filepath}")
            return filepath
            
        except Exception as ex:
            logger.error(f"Failed to generate both report types: {str(ex)}")
            # Write a basic plain text report in case of extreme failures
            filename = f"executive_report_{timestamp}.txt"
            filepath = os.path.join(output_dir, filename)
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(f"CYBER SECURITY SYSTEM SUMMARY: {timestamp}\n")
                f.write(f"KPIs: {kpis}\n")
                f.write(f"Incidents catalog: {incidents}\n")
            return filepath
