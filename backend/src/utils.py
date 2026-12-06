import os
import random
import logging
from datetime import datetime, timedelta
import pandas as pd
import numpy as np

# Configure Logger
logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(asctime)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("ThreatDetector")

def ensure_directories():
    """
    Ensures that the required project folder structure is created.
    """
    dirs = [
        "data/raw",
        "data/processed",
        "reports",
        "notebooks"
    ]
    for d in dirs:
        if not os.path.exists(d):
            os.makedirs(d)
            logger.info(f"Created directory: {d}")
        else:
            logger.debug(f"Directory already exists: {d}")

def generate_synthetic_data(num_records=1000):
    """
    Generates realistic cybersecurity datasets: login_logs.csv and network_traffic.csv,
    seeding specific common attack patterns (Brute Force, Port Scan, Data Exfiltration).
    """
    ensure_directories()
    
    # Establish base timestamp (last 7 days)
    base_time = datetime.now() - timedelta(days=7)
    
    logger.info(f"Generating synthetic logs starting from {base_time.strftime('%Y-%m-%d')}...")

    # --- PART 1: LOGIN LOGS ---
    login_events = []
    users = ["admin", "system_eng", "dppel", "jdoe", "asmith", "guest_user", "db_admin"]
    ips = [f"192.168.1.{i}" for i in range(10, 100)]
    locations = ["US", "GR", "DE", "UK", "CA", "FR"]
    reasons = ["Incorrect password", "Account locked", "MFA timeout", "Unknown username"]

    # Generate standard login traffic
    for i in range(num_records):
        timestamp = base_time + timedelta(
            seconds=random.randint(0, 7 * 24 * 3600)
        )
        user = random.choice(users)
        source_ip = random.choice(ips)
        
        # 92% standard success rate, 8% standard fails (typos)
        is_success = random.random() > 0.08
        status = "Success" if is_success else "Failed"
        reason = "N/A" if is_success else random.choice(reasons)
        device_id = f"DEV-{random.randint(1000, 9999)}"
        loc = random.choice(locations)
        
        login_events.append({
            "timestamp": timestamp.isoformat(),
            "event_id": f"LGN-{100000 + i}",
            "user_id": user,
            "source_ip": source_ip,
            "login_status": status,
            "device_id": device_id,
            "failure_reason": reason,
            "location": loc
        })
        
    # SEED ANOMALY 1: Brute-Force Attack
    # Attacker IP rapid-fires 15 failed logins on user "admin" in 2 minutes, then finally succeeds (or fails).
    brute_ip = "198.51.100.45"
    brute_user = "admin"
    brute_time = base_time + timedelta(days=3, hours=14, minutes=10) # Seed in the middle
    logger.info(f"Seeding Brute-Force anomaly: IP {brute_ip} targeting user '{brute_user}'")
    
    for i in range(15):
        timestamp = brute_time + timedelta(seconds=i * 8) # rapid succession
        login_events.append({
            "timestamp": timestamp.isoformat(),
            "event_id": f"LGN-BF-{i}",
            "user_id": brute_user,
            "source_ip": brute_ip,
            "login_status": "Failed",
            "device_id": "DEV-9999",
            "failure_reason": "Incorrect password",
            "location": "RU"
        })
    # Final successful attempt indicating compromise
    login_events.append({
        "timestamp": (brute_time + timedelta(seconds=125)).isoformat(),
        "event_id": "LGN-BF-SUCCESS",
        "user_id": brute_user,
        "source_ip": brute_ip,
        "login_status": "Success",
        "device_id": "DEV-9999",
        "failure_reason": "N/A",
        "location": "RU"
    })

    df_logins = pd.DataFrame(login_events)
    df_logins = df_logins.sort_values(by="timestamp").reset_index(drop=True)
    raw_login_path = "data/raw/login_logs.csv"
    df_logins.to_csv(raw_login_path, index=False)
    logger.info(f"Saved {len(df_logins)} login records to '{raw_login_path}'")


    # --- PART 2: NETWORK TRAFFIC LOGS ---
    net_events = []
    internal_ips = [f"192.168.1.{i}" for i in range(10, 50)]
    external_ips = [f"203.0.113.{i}" for i in range(1, 20)] + [f"8.8.8.{i}" for i in range(1, 5)]
    common_ports = [80, 443, 22, 53, 3306]

    # Generate standard network traffic
    for i in range(num_records):
        timestamp = base_time + timedelta(
            seconds=random.randint(0, 7 * 24 * 3600)
        )
        src = random.choice(internal_ips)
        dst = random.choice(external_ips)
        port = random.choice(common_ports)
        proto = "TCP" if port in [80, 443, 22, 3306] else "UDP"
        
        # Regular transaction sizes
        bytes_sent = random.randint(100, 1500) if port == 53 else random.randint(500, 50000)
        bytes_recv = random.randint(100, 1000) if port == 53 else random.randint(1000, 250000)
        packets = random.randint(2, 50)
        duration = round(random.uniform(0.1, 15.0), 3)
        
        net_events.append({
            "timestamp": timestamp.isoformat(),
            "flow_id": f"NET-{100000 + i}",
            "source_ip": src,
            "dest_ip": dst,
            "dest_port": port,
            "protocol": proto,
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_recv,
            "packet_count": packets,
            "duration": duration
        })

    # SEED ANOMALY 2: Port Scanning Attack
    # Source IP scans 60 different ports sequentially on an internal target in 1 minute.
    scanner_ip = "203.0.113.111"
    victim_ip = "192.168.1.50"
    scan_time = base_time + timedelta(days=4, hours=22, minutes=5)
    logger.info(f"Seeding Port Scanning anomaly: IP {scanner_ip} probing {victim_ip}")
    
    for port in range(1000, 1060): # 60 ports
        timestamp = scan_time + timedelta(milliseconds=port - 1000)
        net_events.append({
            "timestamp": timestamp.isoformat(),
            "flow_id": f"NET-SCAN-{port}",
            "source_ip": scanner_ip,
            "dest_ip": victim_ip,
            "dest_port": port,
            "protocol": "TCP",
            "bytes_sent": 40, # small TCP SYN size
            "bytes_received": 0, # closed port or filtered
            "packet_count": 1,
            "duration": 0.001
        })

    # SEED ANOMALY 3: Data Exfiltration (Heavy Traffic Volume)
    # An internal user IP exfiltrates a huge dataset to an external IP
    exfil_src = "192.168.1.25"
    exfil_dst = "198.51.100.99"
    exfil_time = base_time + timedelta(days=5, hours=9, minutes=30)
    logger.info(f"Seeding Data Exfiltration anomaly: IP {exfil_src} uploading huge payloads to {exfil_dst}")
    
    # 5.2 Gigabytes sent in a single flow
    net_events.append({
        "timestamp": exfil_time.isoformat(),
        "flow_id": "NET-EXFIL-001",
        "source_ip": exfil_src,
        "dest_ip": exfil_dst,
        "dest_port": 443,
        "protocol": "TCP",
        "bytes_sent": 5584200000, # ~5.2 GB
        "bytes_received": 12450000, # standard download headers
        "packet_count": 3850000,
        "duration": 7200.0 # 2 hours
    })

    df_net = pd.DataFrame(net_events)
    df_net = df_net.sort_values(by="timestamp").reset_index(drop=True)
    raw_net_path = "data/raw/network_traffic.csv"
    df_net.to_csv(raw_net_path, index=False)
    logger.info(f"Saved {len(df_net)} network records to '{raw_net_path}'")

    return raw_login_path, raw_net_path
