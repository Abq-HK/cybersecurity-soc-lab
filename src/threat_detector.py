#!/usr/bin/env python3
"""
Threat Detector - Detect security threats from logs
Rule-based detection engine
"""

import sqlite3
import json
from datetime import datetime, timedelta


class ThreatDetector:
    def __init__(self, db_path='data/logs.db'):
        self.db_path = db_path
        self.threats = []
    
    def detect_brute_force(self, time_window=5, threshold=5):
        """Detect brute force attacks"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get failed logins in last N minutes
        since = (datetime.now() - timedelta(minutes=time_window)).isoformat()
        
        cursor.execute('''
            SELECT source_ip, COUNT(*) as attempts
            FROM security_logs
            WHERE event_type = 'failed_login'
            AND timestamp > ?
            GROUP BY source_ip
            HAVING attempts >= ?
        ''', (since, threshold))
        
        results = cursor.fetchall()
        conn.close()
        
        for ip, count in results:
            threat = {
                'type': 'brute_force',
                'source_ip': ip,
                'severity': 'high',
                'details': f'{count} failed login attempts in {time_window} minutes',
                'timestamp': datetime.now().isoformat(),
                'recommendation': 'Block IP immediately, investigate account'
            }
            self.threats.append(threat)
            print(f"[!] BRUTE FORCE DETECTED: {ip} ({count} attempts)")
        
        return len(results)
    
    def detect_port_scan(self, unique_ports_threshold=10):
        """Detect port scanning activity"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Look for multiple destination ports from same source
        cursor.execute('''
            SELECT source_ip, COUNT(DISTINCT destination_ip) as unique_targets
            FROM security_logs
            WHERE timestamp > datetime('now', '-10 minutes')
            GROUP BY source_ip
            HAVING unique_targets >= ?
        ''', (unique_ports_threshold,))
        
        results = cursor.fetchall()
        conn.close()
        
        for ip, count in results:
            threat = {
                'type': 'port_scan',
                'source_ip': ip,
                'severity': 'medium',
                'details': f'Possible port scan: {count} unique targets',
                'timestamp': datetime.now().isoformat(),
                'recommendation': 'Monitor traffic, check firewall logs'
            }
            self.threats.append(threat)
            print(f"[!] PORT SCAN DETECTED: {ip} ({count} targets)")
        
        return len(results)
    
    def detect_privilege_escalation(self):
        """Detect unauthorized admin access"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Admin logins from non-admin IPs
        cursor.execute('''
            SELECT source_ip, timestamp
            FROM security_logs
            WHERE event_type = 'admin_login'
            AND source_ip NOT LIKE '192.168.10.%'
            AND timestamp > datetime('now', '-1 hour')
        ''')
        
        results = cursor.fetchall()
        conn.close()
        
        for ip, timestamp in results:
            threat = {
                'type': 'privilege_escalation',
                'source_ip': ip,
                'severity': 'critical',
                'details': 'Admin access from non-admin network',
                'timestamp': timestamp,
                'recommendation': 'Immediate investigation required'
            }
            self.threats.append(threat)
            print(f"[!] PRIVILEGE ESCALATION: {ip}")
        
        return len(results)
    
    def run_all_detections(self):
        """Run all detection rules"""
        print(f"\n{'='*50}")
        print("THREAT DETECTION ENGINE")
        print(f"{'='*50}")
        print(f"Time: {datetime.now().isoformat()}")
        print()
        
        self.detect_brute_force()
        self.detect_port_scan()
        self.detect_privilege_escalation()
        
        print(f"\n{'='*50}")
        print(f"Total threats detected: {len(self.threats)}")
        print(f"{'='*50}")
        
        return self.threats
    
    def get_threat_report(self):
        """Generate threat report"""
        return {
            'timestamp': datetime.now().isoformat(),
            'total_threats': len(self.threats),
            'threats_by_severity': {
                'critical': len([t for t in self.threats if t['severity'] == 'critical']),
                'high': len([t for t in self.threats if t['severity'] == 'high']),
                'medium': len([t for t in self.threats if t['severity'] == 'medium']),
                'low': len([t for t in self.threats if t['severity'] == 'low'])
            },
            'threats': self.threats
        }


# Test
if __name__ == "__main__":
    detector = ThreatDetector()
    threats = detector.run_all_detections()
    
    # Save report
    report = detector.get_threat_report()
    with open('data/threat_report.json', 'w') as f:
        json.dump(report, f, indent=2)
    print("\n[+] Report saved to data/threat_report.json")