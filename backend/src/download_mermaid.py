import base64
import urllib.request
import os

mermaid_code = """graph TD
    subgraph 3. Cognitive Intelligence Layer
        SummaryEngine -->|SHAP attributions| XAI_Explainer[XAI Explainer]
        XAI_Explainer -->|Thread-Safe Cache| TTL_Cache_Service[TTL Cache Service]
    end

    subgraph 1. API Ingress & Route Layer
        FastAPI_Server[FastAPI Server app.main] -->|WebSocket Ingress| WebSocket_Routes[app.websocket.websocket_routes]
        FastAPI_Server -->|Router Mounts| Reports_Router[app.routes.reports]
        FastAPI_Server -->|Router Mounts| Anomalies_Router[app.routes.anomalies]
        FastAPI_Server -->|Router Mounts| Investigation_Router[app.routes.investigation]
    end

    subgraph 2. Analytical Service Layer
        Anomalies_Router -->|Ingest Forms| ProcessingService[ProcessingService]
        Investigation_Router -->|Triage & Notes| IncidentService[IncidentService]
        
        ProcessingService -->|3. Run Score| ThreatStreamService[ThreatStreamService]
        ProcessingService -->|2. ML Inference| AnomalyService[AnomalyService Isolation Forest]
        ProcessingService -->|1. Deterministic Clean| SecurityDataPreprocessor[SecurityDataPreprocessor]
        
        ThreatStreamService -->|Triggers Breach| IncidentService
        
        IncidentService -->|Forensic Patterns| ForensicAnalysis[ForensicAnalysis Engine]
        IncidentService -->|Aggregation Timeline| TimelineBuilder[TimelineBuilder]
    end

    subgraph 4. Storage & Persistence Layer
        ProcessingService & IncidentService & ThreatStreamService -->|SQLAlchemy ORM| ThreatRepository[ThreatRepository]
        ThreatRepository -->|Raw & Flagged Logs| SQLite_DB[(SQLite DB threat_system.db)]
        ThreatRepository -->|Ticketing Schema| Incidents_Table[(Incidents Table)]
    end

    subgraph 5. Real-Time Telemetry & Reports
        Reports_Router -->|Document Compiler| PDFGenerator[PDFGenerator]
        ThreatStreamService & IncidentService -->|Active Broadcasts| WebSocketManager[WebSocketManager ws_manager]
        WebSocketManager -->|Real-Time WebSockets| Flutter_Console[Flutter Analyst Console]
    end"""

# Base64 encode the mermaid syntax
encoded = base64.b64encode(mermaid_code.encode('utf-8')).decode('utf-8')
url = f"https://mermaid.ink/img/{encoded}"

output_dir = r"C:\Users\dppel\.gemini\antigravity\scratch\intelligent-cyber-threat-system\docs\diagrams"
os.makedirs(output_dir, exist_ok=True)
output_path = os.path.join(output_dir, "system_architecture_flowchart.png")

print(f"Downloading exact rendered Mermaid diagram from: {url}")

req = urllib.request.Request(
    url, 
    headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'}
)

try:
    with urllib.request.urlopen(req) as response:
        with open(output_path, 'wb') as out_file:
            out_file.write(response.read())
    print(f"Success! Saved exact PNG to: {output_path}")
except Exception as e:
    print(f"Error downloading: {e}")
