 #!/usr/bin/env python3
"""
Log Ingestor - Collect and store security logs
SIEM data collection simulation
"""

import sqlite3
import json
from datetime import datetime
import re


class LogIngestor:
    def __init__(self, db_path='data/logs.db'):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize SQLite database for logs"""
        import os
        os.makedirs('data', exist_ok=True)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                event_type TEXT,
                severity TEXT,
                raw_log TEXT,
                parsed_data TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def parse_auth_log(self, log_line):
        """Parse SSH/Auth log line"""
        # Example: "Mar 22 10:30:45 server sshd[1234]: Failed password for root from 192.168.1.100 port 22"
        
        pattern = r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*Failed password.*from\s+(\d+\.\d+\.\d+\.\d+)'
        match = re.search(pattern, log_line)
        
        if match:
            return {
                'timestamp': f"2025 {match.group(1)}",
                'source_ip': match.group(2),
                'event_type': 'failed_login',
                'severity': 'medium'
            }
        return None
    
    def parse_web_log(self, log_line):
        """Parse web server log"""
        # Example: "192.168.1.50 - - [22/Mar/2025:10:30:45] \"GET /admin.php HTTP/1.1\" 404"
        
        pattern = r'(\d+\.\d+\.\d+\.\d+).*\"(GET|POST)\s+([^\"]+)\".*(\d{3})'
        match = re.search(pattern, log_line)
        
        if match:
            return {
                'source_ip': match.group(1),
                'method': match.group(2),
                'path': match.group(3),
                'status': match.group(4),
                'event_type': 'web_access',
                'severity': 'low' if match.group(4) == '200' else 'medium'
            }
        return None
    
    def ingest_log(self, log_data, source='manual'):
        """Store log in database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = log_data.get('timestamp', datetime.now().isoformat())
        
        cursor.execute('''
            INSERT INTO security_logs 
            (timestamp, source_ip, destination_ip, event_type, severity, raw_log, parsed_data)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            timestamp,
            log_data.get('source_ip', 'unknown'),
            log_data.get('destination_ip', 'local'),
            log_data.get('event_type', 'unknown'),
            log_data.get('severity', 'low'),
            str(log_data),
            json.dumps(log_data)
        ))
        
        conn.commit()
        conn.close()
        print(f"[+] Log ingested: {log_data.get('event_type')} from {log_data.get('source_ip')}")
    
    def generate_sample_logs(self, count=50):
        """Generate sample logs for testing"""
        import random
        
        ips = [f"192.168.1.{i}" for i in range(10, 30)]
        events = ['failed_login', 'successful_login', 'port_scan', 'file_access', 'admin_login']
        severities = ['low', 'medium', 'high', 'critical']
        
        for i in range(count):
            log = {
                'timestamp': datetime.now().isoformat(),
                'source_ip': random.choice(ips),
                'destination_ip': '192.168.1.1',
                'event_type': random.choice(events),
                'severity': random.choice(severities),
                'details': f'Sample event {i}'
            }
            self.ingest_log(log)
        
        print(f"[+] Generated {count} sample logs")

# Test
if __name__ == "__main__":
    ingestor = LogIngestor()
    
    # Generate sample data
    ingestor.generate_sample_logs(20)
    
    # Parse real log
    sample_log = "Mar 22 10:30:45 server sshd[1234]: Failed password for root from 192.168.1.100 port 22"
    parsed = ingestor.parse_auth_log(sample_log)
    if parsed:
        ingestor.ingest_log(parsed)
