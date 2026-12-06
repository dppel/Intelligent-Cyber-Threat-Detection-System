#!/usr/bin/env python
"""
[SOC] Intelligent Cyber Threat Detection System — Interactive Demonstration Simulator
This script demonstrates the deterministic rules heuristics, machine learning predictions,
and automated SOC ticketing engine in action by uploading realistic threat sequences.
"""

import os
import sys
import json
import time
import urllib.request
import urllib.error
from datetime import datetime

# Reconfigure sys.stdout to utilize UTF-8 to prevent Windows terminal encoding failures
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

# ANSI Terminal Colors
GREEN = "\033[92m"
BLUE = "\033[94m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

API_BASE_URL = "http://localhost:8000"

def print_banner():
    banner = f"""
{CYAN}{BOLD}=============================================================================
[SOC] INTELLIGENT CYBER THREAT MONITORING SYSTEM — DEMO SIMULATOR
============================================================================={RESET}
"""
    print(banner)

def check_backend_status():
    """Checks if the FastAPI server is running on localhost:8000."""
    try:
        response = urllib.request.urlopen(f"{API_BASE_URL}/health", timeout=2)
        if response.status == 200:
            return True
    except Exception:
        pass
    return False

def make_multipart_post(url, file_path, log_type):
    """Sends a multipart form-data POST request to upload log files."""
    boundary = "----CyberThreatSimulatorBoundary"
    
    with open(file_path, "r", encoding="utf-8") as f:
        file_content = f.read()

    # Construct multipart request payload body
    body = []
    body.append(f"--{boundary}")
    body.append(f'Content-Disposition: form-data; name="log_type"')
    body.append("")
    body.append(log_type)
    
    body.append(f"--{boundary}")
    body.append(f'Content-Disposition: form-data; name="file"; filename="{os.path.basename(file_path)}"')
    body.append("Content-Type: application/json")
    body.append("")
    body.append(file_content)
    body.append(f"--{boundary}--")
    body.append("")
    
    payload = "\r\n".join(body).encode("utf-8")
    
    req = urllib.request.Request(url, data=payload, method="POST")
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    
    try:
        with urllib.request.urlopen(req) as res:
            return json.loads(res.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        print(f"{RED}[ERROR] API call failed with status {e.code}: {e.read().decode('utf-8')}{RESET}")
        return None
    except Exception as e:
        print(f"{RED}[ERROR] HTTP POST failed: {e}{RESET}")
        return None

def fetch_json(url):
    """Fetches details from a specific API endpoint."""
    try:
        with urllib.request.urlopen(url) as res:
            return json.loads(res.read().decode("utf-8"))
    except Exception as e:
        print(f"{RED}[ERROR] Failed to fetch data: {e}{RESET}")
        return None

def run_online_demo():
    print(f"{GREEN}[ONLINE] Core FastAPI system detected! Running dynamic live simulation...{RESET}\n")
    
    # 1. Paths
    demo_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    auth_log_path = os.path.join(demo_dir, "sample_logs", "sample_auth_compromise.csv")
    net_log_path = os.path.join(demo_dir, "sample_logs", "sample_network_scan.csv")
    
    # 2. Upload Auth Compromise
    print(f"{BLUE}[STEP 1/4] Ingesting Authorization Compromise Event Sequence...{RESET}")
    print(f"       File: {os.path.basename(auth_log_path)}")
    res_auth = make_multipart_post(f"{API_BASE_URL}/anomalies/upload", auth_log_path, "auth")
    if res_auth:
        print(f"{GREEN}[SUCCESS] Auth log cluster ingested. System processed {res_auth.get('processed_records', 0)} items.{RESET}")
    print("-" * 70)
    time.sleep(1)

    # 3. Upload Network Port Scan & Exfil
    print(f"{BLUE}[STEP 2/4] Ingesting Network Reconnaissance & Exfiltration Probe Sequence...{RESET}")
    print(f"       File: {os.path.basename(net_log_path)}")
    res_net = make_multipart_post(f"{API_BASE_URL}/anomalies/upload", net_log_path, "network")
    if res_net:
        print(f"{GREEN}[SUCCESS] Network log cluster ingested. System processed {res_net.get('processed_records', 0)} items.{RESET}")
    print("-" * 70)
    time.sleep(1)

    # 4. Trigger Retraining to update ML threat weights
    print(f"{BLUE}[STEP 3/4] Retraining Anomalies Profile Baseline Models...{RESET}")
    retrain_res = fetch_json(f"{API_BASE_URL}/anomalies/retrain")
    if retrain_res:
        print(f"{GREEN}[SUCCESS] ML Isolation Forest profiles updated successfully.{RESET}")
    print("-" * 70)
    time.sleep(1)

    # 5. Fetch SOC incidents ticketing queue to verify auto-incident ticket creations
    print(f"{BLUE}[STEP 4/4] Inquiring SOC Ticketing Queue for Target IP 192.168.1.185...{RESET}")
    incidents = fetch_json(f"{API_BASE_URL}/investigation/incidents?source_ip=192.168.1.185")
    
    if incidents:
        print(f"\n{MAGENTA}{BOLD}[SOC] ACTIVE INCIDENT TRIAGE REPORT FOR TARGET HOST{RESET}")
        for inc in incidents:
            print(f"   {BOLD}Ticket ID:{RESET} #{inc['id']}")
            print(f"   {BOLD}Target IP:{RESET} {inc['source_ip']}")
            
            sev_color = RED if inc['severity'] in ["Critical", "High"] else YELLOW
            print(f"   {BOLD}Risk Severity:{RESET} {sev_color}{inc['severity']}{RESET}")
            print(f"   {BOLD}Investigation Status:{RESET} {BLUE}{inc['status']}{RESET}")
            print(f"   {BOLD}Threat Signature Details:{RESET} {inc['description']}")
            print(f"   {BOLD}Analyst Timeline Comments:{RESET}")
            for note in inc.get('analyst_notes', []):
                print(f"     - [{note['timestamp']}] {BOLD}{note['author']}:{RESET} {note['note']}")
            print("-" * 70)
    else:
        print(f"{YELLOW}[WARN] No active incidents found for IP 192.168.1.185. Confirm if threat thresholds have been breached.{RESET}")

def run_offline_demo():
    print(f"{YELLOW}[OFFLINE] FastAPI server is currently offline or unreachable on port 8000.{RESET}")
    print(f"To run the dynamic live simulation, please launch the backend server first:")
    print(f"   {BOLD}cd backend{RESET}")
    print(f"   {BOLD}..\\.venv\\Scripts\\uvicorn app.main:app --reload{RESET}\n")
    print(f"{CYAN}Initializing Offline Dry-Run Rules Engine Simulator...{RESET}\n")
    
    # Static mock parsing demonstration
    print(f"{BLUE}[MOCK INGEST] Analyzing Authorization Log Stream...{RESET}")
    failed_logins = 3
    success_after_failure = True
    print(f"   -> Detected {failed_logins} sequential authentication failures.")
    print(f"   -> Detected successful login for username 'admin' following failures.")
    
    if failed_logins >= 3 and success_after_failure:
        print(f"   {RED}{BOLD}[TRIGGER] VIOLATED SIGNATURE RULE: 'Brute-Force Login followed by Successful Entry Cycle'{RESET}")
        print(f"   {RED}{BOLD}[STATUS] HIGH-RISK INCIDENT TICKET AUTO-CREATED.{RESET}")
        print(f"   Description: Multi-step host compromise cycle detected. Outlier anomaly score raised.")
        
    print("-" * 70)
    
    print(f"{BLUE}[MOCK INGEST] Analyzing Network Traffic Flow Stream...{RESET}")
    unique_ports = 11
    outbound_bytes = 650000 # 650 KB
    print(f"   -> Monitored connection probes to {unique_ports} unique ports.")
    print(f"   -> Monitored egress flow size: {outbound_bytes / 1000:.1f} KB to external IP 203.0.113.88.")
    
    if unique_ports > 10 and outbound_bytes > 500000:
        print(f"   {RED}{BOLD}[TRIGGER] VIOLATED SIGNATURE RULE: 'Reconnaissance scans followed by Volumetric Exfiltration Spike'{RESET}")
        print(f"   {RED}{BOLD}[STATUS] INCIDENT CORRELATION ID GENERATED & LINKED TO TICKET #{int(time.time()) % 10000}.{RESET}")
        print(f"   Description: Suspicious probe and exfil sequences mapped to single target IP host.")
        
    print(f"\n{GREEN}[SUCCESS] Offline dry-run simulation completed successfully.{RESET}")

def main():
    print_banner()
    if check_backend_status():
        run_online_demo()
    else:
        run_offline_demo()

if __name__ == "__main__":
    main()
