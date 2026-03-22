#!/usr/bin/env python3
"""
SOC Dashboard - Visual analytics for security data
"""

import sqlite3
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from datetime import datetime, timedelta


class SOCDashboard:
    def __init__(self, db_path='../data/logs.db'):
        self.db_path = db_path
    
    def plot_events_over_time(self):
        """Plot security events timeline"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get events per hour
        cursor.execute('''
            SELECT strftime('%H', timestamp) as hour, 
                   event_type, 
                   COUNT(*) as count
            FROM security_logs
            WHERE timestamp > datetime('now', '-24 hours')
            GROUP BY hour, event_type
            ORDER BY hour
        ''')
        
        data = cursor.fetchall()
        conn.close()
        
        if not data:
            print("No data for plotting")
            return
        
        # Prepare data
        hours = sorted(set([d[0] for d in data]))
        event_types = set([d[1] for d in data])
        
        fig, ax = plt.subplots(figsize=(12, 6))
        
        for event_type in event_types:
            counts = [d[2] for d in data if d[1] == event_type]
            hours_for_type = [d[0] for d in data if d[1] == event_type]
            ax.plot(hours_for_type, counts, marker='o', label=event_type)
        
        ax.set_xlabel('Hour')
        ax.set_ylabel('Event Count')
        ax.set_title('Security Events Over Last 24 Hours')
        ax.legend()
        ax.grid(True, alpha=0.3)
        plt.xticks(rotation=45)
        plt.tight_layout()
        
        plt.savefig('reports/events_timeline.png', dpi=150)
        print("[+] Timeline saved to reports/events_timeline.png")
        plt.close()
    
    def plot_severity_distribution(self):
        """Plot severity pie chart"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT severity, COUNT(*) as count
            FROM security_logs
            GROUP BY severity
        ''')
        
        data = cursor.fetchall()
        conn.close()
        
        if not data:
            return
        
        severities = [d[0] for d in data]
        counts = [d[1] for d in data]
        
        colors = {'critical': '#ff4444', 'high': '#ff8800', 'medium': '#ffcc00', 'low': '#44ff44'}
        color_list = [colors.get(s, '#888888') for s in severities]
        
        fig, ax = plt.subplots(figsize=(8, 8))
        ax.pie(counts, labels=severities, autopct='%1.1f%%', colors=color_list, startangle=90)
        ax.set_title('Security Events by Severity')
        
        plt.savefig('reports/severity_distribution.png', dpi=150)
        print("[+] Severity chart saved to reports/severity_distribution.png")
        plt.close()
    
    def generate_html_report(self):
        """Generate HTML dashboard"""
        html = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>SOC Dashboard</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .header { background: #333; color: white; padding: 20px; }
                .metric { display: inline-block; margin: 20px; padding: 20px; 
                         background: #f0f0f0; border-radius: 10px; }
                .critical { background: #ff4444; color: white; }
                .high { background: #ff8800; }
            </style>
        </head>
        <body>
            <div class="header">
                <h1>🔒 Security Operations Center Dashboard</h1>
                <p>Generated: """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
            </div>
            
            <div class="metric">
                <h3>Total Events</h3>
                <p>See database for details</p>
            </div>
            
            <div class="metric high">
                <h3>High Priority</h3>
                <p>Check alerts</p>
            </div>
            
            <h2>Charts</h2>
            <img src="events_timeline.png" width="100%">
            <img src="severity_distribution.png" width="50%">
        </body>
        </html>
        """
        
        with open('reports/dashboard.html', 'w') as f:
            f.write(html)
        print("[+] HTML dashboard saved to reports/dashboard.html")


# Test
if __name__ == "__main__":
    import os
    os.makedirs('reports', exist_ok=True)
    
    dashboard = SOCDashboard()
    dashboard.plot_events_over_time()
    dashboard.plot_severity_distribution()
    dashboard.generate_html_report()
    
    print("\n✅ Dashboard generated successfully!")