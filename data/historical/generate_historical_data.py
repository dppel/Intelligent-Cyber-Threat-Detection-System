import os
import pandas as pd
import numpy as np

def generate_historical_dataset(filepath: str, num_samples: int = 600):
    """
    Generates a realistic historical dataset for cyber threat escalation prediction.
    Models normal traffic profiles alongside specific threat patterns.
    """
    np.random.seed(42)
    
    data = []
    
    # Categories:
    # 0: Normal Users (low volumes, low failed ratio, in-hours)
    # 1: Brute-Force Attacker (high failed logins, targeting unique users)
    # 2: Port Scanner (high flow counts, query many ports)
    # 3: Data Exfiltrator (high bytes uploaded, out-of-hours)
    # 4: Web Exploits / Command Injections (trigger rule signatures)
    
    for i in range(num_samples):
        # 75% Normal Traffic
        if i < int(num_samples * 0.75):
            total_logins = np.random.randint(1, 10)
            failed_logins = np.random.choice([0, 1], p=[0.9, 0.1])
            failed_login_ratio = failed_logins / total_logins
            unique_users_targeted = 1 if total_logins > 0 else 0
            
            total_flows = np.random.randint(5, 50)
            total_bytes_sent = float(np.random.randint(1000, 50000))
            total_bytes_received = float(np.random.randint(2000, 100000))
            bytes_sent_per_flow_avg = total_bytes_sent / total_flows
            unique_ports_contacted = np.random.randint(1, 5)
            scanned_ports_ratio = unique_ports_contacted / total_flows
            
            out_of_hours_ratio = np.random.uniform(0.0, 0.25)
            rules_violated_count = 0
            # Isolation Forest outputs high score (closer to normal)
            if_confidence = np.random.uniform(0.0, 0.3)
            
            threat_escalated = 0
            ip = f"192.168.1.{np.random.randint(10, 250)}"
            
        # 8% Brute Force
        elif i < int(num_samples * 0.83):
            total_logins = np.random.randint(30, 150)
            failed_logins = np.random.randint(int(total_logins * 0.8), total_logins)
            failed_login_ratio = failed_logins / total_logins
            unique_users_targeted = np.random.randint(3, 15)
            
            total_flows = np.random.randint(5, 20)
            total_bytes_sent = float(np.random.randint(1000, 5000))
            total_bytes_received = float(np.random.randint(1000, 5000))
            bytes_sent_per_flow_avg = total_bytes_sent / total_flows
            unique_ports_contacted = np.random.randint(1, 3)
            scanned_ports_ratio = unique_ports_contacted / total_flows
            
            out_of_hours_ratio = np.random.uniform(0.5, 0.95)
            rules_violated_count = np.random.randint(1, 3)
            if_confidence = np.random.uniform(0.6, 0.95)
            
            threat_escalated = 1
            ip = f"10.0.2.{np.random.randint(10, 250)}"
            
        # 7% Port Scanners
        elif i < int(num_samples * 0.90):
            total_logins = np.random.choice([0, 1])
            failed_logins = 0
            failed_login_ratio = 0.0
            unique_users_targeted = total_logins
            
            total_flows = np.random.randint(100, 500)
            # Port scanning contacts many different ports in rapid succession
            unique_ports_contacted = np.random.randint(80, total_flows)
            scanned_ports_ratio = unique_ports_contacted / total_flows
            total_bytes_sent = float(total_flows * np.random.randint(40, 80))  # tiny packets
            total_bytes_received = float(total_flows * np.random.randint(40, 80))
            bytes_sent_per_flow_avg = total_bytes_sent / total_flows
            
            out_of_hours_ratio = np.random.uniform(0.3, 0.8)
            rules_violated_count = np.random.randint(1, 2)
            if_confidence = np.random.uniform(0.7, 0.95)
            
            threat_escalated = 1
            ip = f"172.16.5.{np.random.randint(10, 250)}"
            
        # 5% Data Exfiltrators
        elif i < int(num_samples * 0.95):
            total_logins = np.random.randint(1, 3)
            failed_logins = 0
            failed_login_ratio = 0.0
            unique_users_targeted = 1
            
            total_flows = np.random.randint(10, 30)
            # Massive bytes sent
            total_bytes_sent = float(np.random.randint(50 * 1024 * 1024, 250 * 1024 * 1024))
            total_bytes_received = float(np.random.randint(5000, 20000))
            bytes_sent_per_flow_avg = total_bytes_sent / total_flows
            unique_ports_contacted = np.random.randint(1, 3)
            scanned_ports_ratio = unique_ports_contacted / total_flows
            
            out_of_hours_ratio = np.random.uniform(0.7, 1.0)
            rules_violated_count = np.random.randint(1, 2)
            if_confidence = np.random.uniform(0.8, 0.98)
            
            threat_escalated = 1
            ip = f"192.168.1.{np.random.randint(200, 254)}"
            
        # 5% Web Exploit Scanners (Log4Shell / Command Injection)
        else:
            total_logins = np.random.randint(0, 2)
            failed_logins = 0
            failed_login_ratio = 0.0
            unique_users_targeted = total_logins
            
            total_flows = np.random.randint(40, 150)
            total_bytes_sent = float(np.random.randint(10000, 50000))
            total_bytes_received = float(np.random.randint(50000, 250000))
            bytes_sent_per_flow_avg = total_bytes_sent / total_flows
            unique_ports_contacted = np.random.randint(2, 8)
            scanned_ports_ratio = unique_ports_contacted / total_flows
            
            out_of_hours_ratio = np.random.uniform(0.4, 0.9)
            # Triggers multiple exploit scanning rules
            rules_violated_count = np.random.randint(2, 4)
            if_confidence = np.random.uniform(0.75, 0.95)
            
            threat_escalated = 1
            ip = f"185.220.101.{np.random.randint(5, 250)}"

        data.append({
            "source_ip": ip,
            "failed_login_ratio": float(failed_login_ratio),
            "out_of_hours_ratio": float(out_of_hours_ratio),
            "unique_users_targeted": int(unique_users_targeted),
            "total_logins": int(total_logins),
            "failed_logins": int(failed_logins),
            "total_flows": int(total_flows),
            "total_bytes_sent": float(total_bytes_sent),
            "total_bytes_received": float(total_bytes_received),
            "bytes_sent_per_flow_avg": float(bytes_sent_per_flow_avg),
            "unique_ports_contacted": int(unique_ports_contacted),
            "scanned_ports_ratio": float(scanned_ports_ratio),
            "rules_violated_count": int(rules_violated_count),
            "isolation_forest_confidence": float(if_confidence),
            "threat_escalated": int(threat_escalated)
        })
        
    df = pd.DataFrame(data)
    
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    df.to_csv(filepath, index=False)
    print(f"Successfully generated historical cybersecurity threat data: {filepath} ({len(df)} samples)")
    return df

if __name__ == "__main__":
    db_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "data", "historical"))
    generate_historical_dataset(os.path.join(db_dir, "historical_threat_data.csv"))
