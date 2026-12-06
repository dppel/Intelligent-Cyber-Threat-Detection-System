# ==============================================================================
# EventStream: Asynchronous Cyber telemetry Simulation Engine
# ==============================================================================

import asyncio
import random
from datetime import datetime
from app.storage.database import SessionLocal
from app.services.event_processing_service import EventProcessingService
from app.utils.logging_config import logger

# Global state variables for background task control
is_paused = False
simulation_task = None

# Simulation Telemetry Assets
IPS_NORMAL = ["192.168.1.10", "10.0.0.15", "172.16.5.8", "192.168.1.25", "10.0.0.40"]
IP_BRUTE_FORCE = "192.168.1.150"
IP_PORT_SCAN = "10.0.0.99"
IP_EXFIL = "172.16.45.220"

# MITRE ATT&CK Scenario Threat Assets
IP_BOTNET = ["192.168.1.160", "192.168.1.161", "192.168.1.162"]
IP_WEB_SCANNER = "192.168.1.170"
IP_MALICIOUS_LDAP = "198.51.100.100"
IP_VULN_SERVER = "10.0.0.15"  # From IPS_NORMAL

USERNAMES = ["admin", "root", "user1", "user2", "backup_agent", "guest", "test_user", "postgres", "oracle"]
PORTS = [21, 22, 23, 25, 53, 80, 110, 443, 1433, 3306, 3389, 5432, 8080]

async def start_simulation_loop():
    """
    Infinite asynchronous background task loop simulating cybersecurity events.
    Automatically pauses when `is_paused = True` to enable clean model recalibrations.
    """
    global is_paused
    logger.info("[Simulator] Background threat simulator loop initiated.")

    while True:
        try:
            if is_paused:
                logger.info("[Simulator] Traffic generation is paused for ML training.")
                await asyncio.sleep(1.0)
                continue

            # Scenario Distribution: 55% Normal, 10% Brute, 10% Scan, 10% Exfil, 5% Botnet, 5% Web Scan, 5% Log4Shell
            scenario = random.choices(
                ["normal", "brute", "scan", "exfil", "botnet", "web_exploit", "log4shell"],
                weights=[55, 10, 10, 10, 5, 5, 5]
            )[0]

            # Resolve log type based on scenario
            if scenario in ["brute", "botnet"]:
                log_type = "auth"
            elif scenario in ["scan", "exfil", "web_exploit", "log4shell"]:
                log_type = "network"
            else:
                log_type = random.choice(["auth", "network"])

            now_iso = datetime.utcnow().isoformat()
            event = {}

            if log_type == "auth":
                if scenario == "brute":
                    event = {
                        "timestamp": now_iso,
                        "source_ip": IP_BRUTE_FORCE,
                        "user_id": random.choice(USERNAMES),
                        "login_status": "Failed"
                    }
                elif scenario == "botnet":
                    event = {
                        "timestamp": now_iso,
                        "source_ip": random.choice(IP_BOTNET),
                        "user_id": random.choice(["root", "admin", "postgres", "oracle"]),
                        "login_status": "Failed"
                    }
                else:
                    event = {
                        "timestamp": now_iso,
                        "source_ip": random.choice(IPS_NORMAL),
                        "user_id": random.choice(USERNAMES),
                        "login_status": random.choices(["Success", "Failed"], weights=[90, 10])[0]
                    }
            else:  # network flow
                if scenario == "scan":
                    event = {
                        "timestamp": now_iso,
                        "source_ip": IP_PORT_SCAN,
                        "destination_ip": "10.0.0.1",
                        "dest_port": random.choice(PORTS),
                        "bytes_sent": random.randint(100, 1000),
                        "bytes_received": random.randint(100, 1000)
                    }
                elif scenario == "exfil":
                    # Exceed 500 MB threshold (in bytes) to trigger rules and scores
                    event = {
                        "timestamp": now_iso,
                        "source_ip": IP_EXFIL,
                        "destination_ip": "8.8.8.8",
                        "dest_port": 443,
                        "bytes_sent": random.randint(520 * 1024 * 1024, 700 * 1024 * 1024),
                        "bytes_received": random.randint(500, 3000)
                    }
                elif scenario == "web_exploit":
                    event = {
                        "timestamp": now_iso,
                        "source_ip": IP_WEB_SCANNER,
                        "destination_ip": random.choice(IPS_NORMAL),
                        "dest_port": random.choice([80, 443, 8080]),
                        "bytes_sent": random.randint(150, 450),
                        "bytes_received": random.randint(300, 1200)
                    }
                elif scenario == "log4shell":
                    event = {
                        "timestamp": now_iso,
                        "source_ip": IP_VULN_SERVER,
                        "destination_ip": IP_MALICIOUS_LDAP,
                        "dest_port": random.choice([389, 1099, 1389]),  # LDAP/RMI/JNDI ports
                        "bytes_sent": random.randint(120, 250),
                        "bytes_received": random.randint(1200, 4800)
                    }
                else:
                    event = {
                        "timestamp": now_iso,
                        "source_ip": random.choice(IPS_NORMAL),
                        "destination_ip": f"192.168.1.{random.randint(2, 254)}",
                        "dest_port": random.choice([80, 443, 8080]),
                        "bytes_sent": random.randint(1000, 80000),
                        "bytes_received": random.randint(3000, 300000)
                    }

            # Ingest raw event in its own localized thread session
            with SessionLocal() as db:
                await EventProcessingService.process_incoming_event(db, event, log_type)

            # Sleep between 1.0 and 2.5 seconds to represent authentic stream intervals
            await asyncio.sleep(random.uniform(1.0, 2.5))

        except Exception as e:
            logger.error(f"[Simulator] Ingestion simulation loop error: {str(e)}")
            await asyncio.sleep(5.0)  # Delay retry to avoid crash loops
