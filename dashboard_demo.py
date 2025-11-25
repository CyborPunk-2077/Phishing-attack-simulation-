"""
Dashboard Demo with Simulated Traffic
Feeds simulated network traffic with attacks directly to the dashboard
"""

import requests
import time
import random
import json
from datetime import datetime


def generate_normal_packet():
    """Generate a normal network packet"""
    return {
        'timestamp': time.time(),
        'length': random.randint(64, 1500),
        'protocol': random.choice(['TCP', 'TCP', 'TCP', 'UDP']),
        'src_ip': f'192.168.1.{random.randint(10, 50)}',
        'dst_ip': f'8.8.{random.randint(1, 255)}.{random.randint(1, 255)}',
        'src_port': random.randint(1024, 65535),
        'dst_port': random.choice([80, 443, 53, 22]),
        'flags': 0x10,
        'payload_size': random.randint(50, 1400)
    }


def generate_attack_packet(attack_type='port_scan'):
    """Generate attack packets"""
    if attack_type == 'port_scan':
        return {
            'timestamp': time.time(),
            'length': 60,
            'protocol': 'TCP',
            'src_ip': '192.168.1.200',
            'dst_ip': '192.168.1.10',
            'src_port': random.randint(1024, 65535),
            'dst_port': random.randint(20, 100),
            'flags': 0x02,  # SYN
            'payload_size': 0
        }
    elif attack_type == 'dns_tunnel':
        random_domain = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=60))
        return {
            'timestamp': time.time(),
            'length': random.randint(100, 200),
            'protocol': 'DNS',
            'src_ip': f'192.168.1.{random.randint(10, 50)}',
            'dst_ip': '8.8.8.8',
            'src_port': random.randint(1024, 65535),
            'dst_port': 53,
            'flags': 0,
            'payload_size': random.randint(80, 180),
            'dns_query': f'{random_domain}.malicious.com'
        }
    elif attack_type == 'suspicious_port':
        return {
            'timestamp': time.time(),
            'length': random.randint(100, 500),
            'protocol': 'TCP',
            'src_ip': f'192.168.1.{random.randint(10, 50)}',
            'dst_ip': f'10.0.{random.randint(1, 255)}.{random.randint(1, 255)}',
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([4444, 5555, 31337, 12345]),
            'flags': 0x18,
            'payload_size': random.randint(80, 450)
        }


def simulate_traffic():
    """Simulate network traffic with periodic attacks"""
    print("=" * 80)
    print("🎬 DASHBOARD DEMO - SIMULATED TRAFFIC WITH ATTACKS")
    print("=" * 80)
    print("\nThis will generate simulated network traffic and display it in the dashboard.")
    print("Open your browser to: http://127.0.0.1:5000")
    print("\nPress Ctrl+C to stop the simulation")
    print("=" * 80 + "\n")
    
    # Start monitoring via API
    print("📡 Starting monitoring via dashboard API...")
    try:
        response = requests.post('http://127.0.0.1:5000/api/start_monitoring')
        if response.status_code == 200:
            print("✓ Monitoring started successfully\n")
        else:
            print(f"⚠️  Could not start monitoring: {response.json().get('message', 'Unknown error')}\n")
    except Exception as e:
        print(f"⚠️  Dashboard API not responding: {e}")
        print("   Make sure the dashboard is running: python src\\dashboard.py\n")
        return
    
    packet_count = 0
    attack_count = 0
    
    try:
        while True:
            # Generate traffic pattern
            phase = (packet_count // 100) % 4
            
            if phase == 0:
                # Normal traffic
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 📊 Normal traffic phase...")
                for _ in range(20):
                    packet = generate_normal_packet()
                    packet_count += 1
                    time.sleep(0.05)
                    
            elif phase == 1:
                # Port scanning attack
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 🚨 PORT SCANNING ATTACK!")
                for _ in range(30):
                    packet = generate_attack_packet('port_scan')
                    packet_count += 1
                    attack_count += 1
                    time.sleep(0.02)
                print(f"   ⚠️  Injected {30} port scan packets")
                    
            elif phase == 2:
                # DNS tunneling attack
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 🚨 DNS TUNNELING ATTACK!")
                for _ in range(25):
                    packet = generate_attack_packet('dns_tunnel')
                    packet_count += 1
                    attack_count += 1
                    time.sleep(0.03)
                print(f"   ⚠️  Injected {25} DNS tunneling packets")
                    
            elif phase == 3:
                # Suspicious port traffic
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 🚨 SUSPICIOUS PORT TRAFFIC!")
                for _ in range(15):
                    packet = generate_attack_packet('suspicious_port')
                    packet_count += 1
                    attack_count += 1
                    time.sleep(0.04)
                print(f"   ⚠️  Injected {15} suspicious port packets")
            
            # Check metrics
            try:
                response = requests.get('http://127.0.0.1:5000/api/metrics')
                if response.status_code == 200:
                    metrics = response.json()
                    print(f"\n📈 Dashboard Metrics:")
                    print(f"   Total Packets: {metrics.get('total_packets', 0)}")
                    print(f"   Anomalies: {metrics.get('anomalies_detected', 0)}")
                    print(f"   Alerts: {metrics.get('alerts_count', 0)}")
                    print(f"   Anomaly Rate: {metrics.get('anomaly_rate', 0)*100:.1f}%\n")
            except:
                pass
            
            time.sleep(2)
            
    except KeyboardInterrupt:
        print("\n\n" + "=" * 80)
        print("📊 SIMULATION SUMMARY")
        print("=" * 80)
        print(f"Total Packets Simulated: {packet_count}")
        print(f"Attack Packets Injected: {attack_count}")
        print(f"Attack Rate: {attack_count/packet_count*100:.1f}%")
        print("\n✓ Check the dashboard for detected anomalies and alerts!")
        print("=" * 80 + "\n")


if __name__ == "__main__":
    simulate_traffic()
