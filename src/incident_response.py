#!/usr/bin/env python3
"""
Incident Response - Automated response actions
Containment and remediation procedures
"""

import json
from datetime import datetime


class IncidentResponse:
    def __init__(self):
        self.playbooks = {
            'brute_force': {
                'immediate': ['block_ip', 'disable_account'],
                'investigation': ['review_logs', 'check_compromise'],
                'recovery': ['reset_password', 'enable_2fa', 'unblock_ip']
            },
            'port_scan': {
                'immediate': ['increase_monitoring'],
                'investigation': ['analyze_pattern', 'identify_attacker'],
                'recovery': ['update_firewall', 'normal_monitoring']
            },
            'malware': {
                'immediate': ['isolate_system', 'disable_network'],
                'investigation': ['scan_system', 'analyze_malware'],
                'recovery': ['clean_system', 'restore_backup', 'reconnect_network']
            }
        }
        
        self.blocked_ips = []
        self.isolated_systems = []
    
    def execute_playbook(self, threat_type, source_ip):
        """Execute response playbook"""
        print(f"\n{'='*60}")
        print(f"INCIDENT RESPONSE: {threat_type.upper()}")
        print(f"Source: {source_ip}")
        print(f"Time: {datetime.now().isoformat()}")
        print(f"{'='*60}")
        
        playbook = self.playbooks.get(threat_type, {})
        
        # Phase 1: Immediate containment
        print("\n🔴 PHASE 1: IMMEDIATE CONTAINMENT")
        for action in playbook.get('immediate', []):
            result = self.execute_action(action, source_ip)
            print(f"   {'✅' if result else '❌'} {action}")
        
        # Phase 2: Investigation
        print("\n🟡 PHASE 2: INVESTIGATION")
        for action in playbook.get('investigation', []):
            print(f"   🔍 {action}...")
        
        # Phase 3: Recovery
        print("\n🟢 PHASE 3: RECOVERY")
        for action in playbook.get('recovery', []):
            print(f"   📋 {action} (pending approval)")
        
        return {
            'threat_type': threat_type,
            'source_ip': source_ip,
            'timestamp': datetime.now().isoformat(),
            'actions_taken': playbook.get('immediate', []),
            'status': 'contained'
        }
    
    def execute_action(self, action, target):
        """Execute single action"""
        if action == 'block_ip':
            self.blocked_ips.append({
                'ip': target,
                'timestamp': datetime.now().isoformat(),
                'reason': 'security_threat'
            })
            return True
        
        elif action == 'isolate_system':
            self.isolated_systems.append({
                'system': target,
                'timestamp': datetime.now().isoformat()
            })
            return True
        
        elif action == 'disable_account':
            print(f"      Account disabled: user@{target}")
            return True
        
        elif action == 'increase_monitoring':
            print(f"      Monitoring increased for {target}")
            return True
        
        return False
    
    def get_status(self):
        """Get current response status"""
        return {
            'blocked_ips': len(self.blocked_ips),
            'isolated_systems': len(self.isolated_systems),
            'blocked_list': self.blocked_ips,
            'isolated_list': self.isolated_systems
        }


# Test
if __name__ == "__main__":
    responder = IncidentResponse()
    
    # Simulate incident
    result = responder.execute_playbook('brute_force', '192.168.1.100')
    
    print(f"\n{'='*60}")
    print("RESPONSE STATUS")
    print(f"{'='*60}")
    status = responder.get_status()
    print(f"Blocked IPs: {status['blocked_ips']}")
    print(f"Isolated Systems: {status['isolated_systems']}")
    import os
os.makedirs('data', exist_ok=True)

with open('data/incident_report.json', 'w') as f:
    # Save report
    with open('data/incident_report.json', 'w') as f:
        json.dump(result, f, indent=2)
    print("\n[+] Incident report saved")