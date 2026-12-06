# Investigation Guide: SOC Incident Triage & Forensic Analytics

This guide explains how security analysts leverage the platform's incident response tickets, chronological timelines, and forensic sequence correlation engines to investigate threats.

---

## 🛠️ Analyst Incident Lifecycle Triage

The incident ticket lifecycle comprises three active states:
1. **Open**: Dynamic threat engine or operator manual action identified elevated risk markers. Ticket created, awaiting active review.
2. **Investigating**: Analyst actively reviewing chronological timelines, adding comments, and running sequence probes.
3. **Resolved**: Mitigation actions (like dynamic quarantines) are complete, firewall rules are released, and threat vectors are suppressed.

---

## 🔍 Forensic Attack Sequences Explained

Deterministic rule violations are clustered into three correlated attack campaigns:

### 1. Brute-Force & Entry Success Cycle
- **Trigger**: 3 or more failed login attempts followed by a successful login attempt on the same host within 30 minutes.
- **Threat Significance**: Represents a high probability of successful credentials spray or brute-force compromise.
- **Analyst Action**: Flag user account, trigger immediate password reset, and inspect connected sessions history.

### 2. Reconnaissance to Exfiltration Sequence
- **Trigger**: Host contacting 10 or more different destination ports within an hour, followed by a volumetric outbound flow exceeding 500 KB.
- **Threat Significance**: High risk of host-level reconnaissance mapping active ports, followed by document extraction (Data Exfiltration).
- **Analyst Action**: Quarantines IP via active firewall rules and inspect exfiltrated destination addresses.

### 3. Multi-Rule Attack Signature
- **Trigger**: Host violating multiple real-time security rules simultaneously (e.g. LDAP exfiltration + Web exploit probes).
- **Threat Significance**: Indicates a highly persistent and active target compromise cycle.
- **Analyst Action**: Immediate quarantine enforcement and credentials revocation.
