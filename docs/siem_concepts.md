# SIEM Concepts Applied

## What is SIEM?
Security Information and Event Management - system to collect, analyze, and respond to security events.

## Components Simulated

| Component | Real SIEM | Our Implementation |
|-----------|-----------|------------------|
| Data Collection | Agents, Syslog | Log Ingestor |
| Normalization | Common Event Format | Python Parser |
| Storage | Elasticsearch, Splunk | SQLite |
| Detection | Correlation Rules | YAML Rules |
| Alerting | Email, SMS, Ticket | Console + File |
| Dashboard | Kibana, Dashboard | Matplotlib + HTML |
| Response | SOAR Playbooks | Python Scripts |

## Detection Methods

### 1. Threshold-Based
- Count events in time window
- Example: &gt;5 failed logins = brute force

### 2. Pattern-Based
- Regex matching
- Example: SQL keywords in URL

### 3. Statistical
- Deviation from baseline
- Example: Unusual traffic volume

### 4. Behavioral
- User/entity behavior
- Example: Admin login from student network

## MITRE ATT&CK Mapping

| Our Detection | MITRE Technique |
|---------------|---------------|
| Brute Force | T1110 - Brute Force |
| SQL Injection | T1190 - Exploit Public-Facing App |
| Port Scan | T1046 - Network Service Scanning |
| Privilege Escalation | T1078 - Valid Accounts |

## Skills from Google Cybersecurity

- ✅ Log analysis and parsing
- ✅ Rule-based detection
- ✅ Incident response procedures
- ✅ Security automation
- ✅ SIEM concepts and architecture