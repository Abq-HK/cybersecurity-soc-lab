#!/usr/bin/env python3
"""
Alert Manager - Handle security alerts
Notification and escalation system
"""

import json
from datetime import datetime


class AlertManager:
    def __init__(self):
        self.alerts = []
        self.escalation_rules = {
            'critical': {'notify': ['admin', 'security_team'], 'immediate': True},
            'high': {'notify': ['admin'], 'immediate': False},
            'medium': {'notify': ['monitoring'], 'immediate': False},
            'low': {'notify': ['log'], 'immediate': False}
        }
    
    def create_alert(self, threat):
        """Create alert from threat"""
        alert = {
            'id': f"ALERT-{datetime.now().strftime('%Y%m%d%H%M%S')}-{len(self.alerts)}",
            'timestamp': datetime.now().isoformat(),
            'severity': threat['severity'],
            'type': threat['type'],
            'source_ip': threat['source_ip'],
            'description': threat['details'],
            'status': 'new',
            'assigned_to': None,
            'actions': []
        }
        
        # Apply escalation
        escalation = self.escalation_rules.get(threat['severity'], {})
        alert['notify'] = escalation.get('notify', ['log'])
        alert['immediate'] = escalation.get('immediate', False)
        
        self.alerts.append(alert)
        
        # Print notification
        icon = '🔴' if threat['severity'] == 'critical' else '🟠' if threat['severity'] == 'high' else '🟡'
        print(f"{icon} ALERT {alert['id']}: {threat['type']} from {threat['source_ip']}")
        
        if alert['immediate']:
            print(f"   ⚡ IMMEDIATE ACTION REQUIRED!")
            print(f"   📧 Notify: {', '.join(alert['notify'])}")
        
        return alert
    
    def acknowledge_alert(self, alert_id, user):
        """Acknowledge alert"""
        for alert in self.alerts:
            if alert['id'] == alert_id:
                alert['status'] = 'acknowledged'
                alert['assigned_to'] = user
                alert['actions'].append(f"Acknowledged by {user} at {datetime.now().isoformat()}")
                print(f"✅ Alert {alert_id} acknowledged by {user}")
                return True
        return False
    
    def resolve_alert(self, alert_id, resolution):
        """Resolve alert"""
        for alert in self.alerts:
            if alert['id'] == alert_id:
                alert['status'] = 'resolved'
                alert['resolution'] = resolution
                alert['actions'].append(f"Resolved: {resolution} at {datetime.now().isoformat()}")
                print(f"✅ Alert {alert_id} resolved: {resolution}")
                return True
        return False
    
    def get_open_alerts(self):
        """Get all open alerts"""
        return [a for a in self.alerts if a['status'] in ['new', 'acknowledged']]
    
    def generate_alert_summary(self):
        """Generate summary report"""
        summary = {
            'total': len(self.alerts),
            'new': len([a for a in self.alerts if a['status'] == 'new']),
            'acknowledged': len([a for a in self.alerts if a['status'] == 'acknowledged']),
            'resolved': len([a for a in self.alerts if a['status'] == 'resolved']),
            'by_severity': {
                'critical': len([a for a in self.alerts if a['severity'] == 'critical']),
                'high': len([a for a in self.alerts if a['severity'] == 'high']),
                'medium': len([a for a in self.alerts if a['severity'] == 'medium']),
                'low': len([a for a in self.alerts if a['severity'] == 'low'])
            }
        }
        return summary
    
    def print_dashboard(self):
        """Print alert dashboard"""
        summary = self.generate_alert_summary()
        
        print(f"\n{'='*60}")
        print("SECURITY ALERT DASHBOARD")
        print(f"{'='*60}")
        print(f"Total Alerts: {summary['total']}")
        print(f"  🔴 New: {summary['new']}")
        print(f"  🟡 Acknowledged: {summary['acknowledged']}")
        print(f"  🟢 Resolved: {summary['resolved']}")
        print()
        print("By Severity:")
        print(f"  🔴 Critical: {summary['by_severity']['critical']}")
        print(f"  🟠 High: {summary['by_severity']['high']}")
        print(f"  🟡 Medium: {summary['by_severity']['medium']}")
        print(f"  🔵 Low: {summary['by_severity']['low']}")
        print(f"{'='*60}")
        
        if summary['new'] > 0:
            print("\n⚠️  ACTION REQUIRED: New unacknowledged alerts!")
            for alert in self.get_open_alerts():
                if alert['status'] == 'new':
                    print(f"   - {alert['id']}: {alert['type']} ({alert['severity']})")


# Test
if __name__ == "__main__":
    manager = AlertManager()
    
    # Simulate alerts
    test_threats = [
        {'type': 'brute_force', 'severity': 'high', 'source_ip': '192.168.1.100', 'details': '10 failed logins'},
        {'type': 'privilege_escalation', 'severity': 'critical', 'source_ip': '192.168.1.50', 'details': 'Admin access from student network'}
    ]
    
    for threat in test_threats:
        manager.create_alert(threat)
    
    manager.print_dashboard()
    
    # Acknowledge one
    if manager.alerts:
        manager.acknowledge_alert(manager.alerts[0]['id'], 'security_analyst')
    
    manager.print_dashboard()