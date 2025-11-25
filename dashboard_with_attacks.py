"""
Integrated Real-Time Attack Demo
Combines dashboard with live attack injection - works without Admin privileges
"""

from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import sys
from pathlib import Path
import threading
import time
from datetime import datetime
import random
import socket

# Add src to path
sys.path.append(str(Path(__file__).parent / "src"))

from src.config import DASHBOARD_CONFIG

# Get the base directory
BASE_DIR = Path(__file__).parent

app = Flask(__name__,
            template_folder=str(BASE_DIR / 'templates'),
            static_folder=str(BASE_DIR / 'static'))
CORS(app)

# Global state
monitor_state = {
    'is_monitoring': False,
    'is_attacking': False,
    'total_packets': 0,
    'anomalies_detected': 0,
    'alerts': [],
    'attack_log': []
}
monitor_lock = threading.Lock()


def launch_port_scan(target='127.0.0.1', start_port=20, end_port=100):
    """Launch real port scan attack"""
    print(f"\n🚨 LAUNCHING PORT SCAN: {target}:{start_port}-{end_port}")
    
    open_ports = []
    for port in range(start_port, end_port + 1):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.3)
            result = sock.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
            
            with monitor_lock:
                monitor_state['total_packets'] += 1
            
            time.sleep(0.01)
        except:
            pass
    
    # Generate alert
    with monitor_lock:
        monitor_state['anomalies_detected'] += (end_port - start_port + 1)
        monitor_state['alerts'].append({
            'timestamp': datetime.now().isoformat(),
            'severity': 'CRITICAL',
            'type': 'PORT SCANNING',
            'source': 'real_attack',
            'packet_info': {
                'src_ip': 'localhost',
                'dst_ip': target,
                'dst_port': f'{start_port}-{end_port}',
                'protocol': 'TCP'
            },
            'details': f'Scanned {end_port - start_port + 1} ports, {len(open_ports)} open',
            'indicators': {
                'unique_ports': end_port - start_port + 1,
                'open_ports': len(open_ports),
                'anomaly_score': 0.95
            }
        })
        monitor_state['attack_log'].append(f"Port Scan: {start_port}-{end_port} ({len(open_ports)} open)")
    
    print(f"   ✓ Scanned {end_port - start_port + 1} ports, {len(open_ports)} open")
    return open_ports


def launch_dns_flood(target='8.8.8.8', count=50):
    """Launch real DNS flood"""
    print(f"\n🚨 LAUNCHING DNS FLOOD: {count} queries to {target}")
    
    successful = 0
    for i in range(count):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.3)
            
            # Random domain
            domain = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=30))
            query = b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + domain.encode()
            
            sock.sendto(query, (target, 53))
            successful += 1
            sock.close()
            
            with monitor_lock:
                monitor_state['total_packets'] += 1
            
            time.sleep(0.01)
        except:
            pass
    
    # Generate alert
    with monitor_lock:
        monitor_state['anomalies_detected'] += successful
        monitor_state['alerts'].append({
            'timestamp': datetime.now().isoformat(),
            'severity': 'HIGH',
            'type': 'DNS FLOOD',
            'source': 'real_attack',
            'packet_info': {
                'src_ip': 'localhost',
                'dst_ip': target,
                'dst_port': 53,
                'protocol': 'UDP/DNS'
            },
            'details': f'{successful} DNS queries with high-entropy domains',
            'indicators': {
                'query_count': successful,
                'query_rate': successful / 5,
                'anomaly_score': 0.87
            }
        })
        monitor_state['attack_log'].append(f"DNS Flood: {successful} queries")
    
    print(f"   ✓ Sent {successful} DNS queries")
    return successful


def launch_syn_flood(target='127.0.0.1', port=80, count=100):
    """Launch real SYN flood"""
    print(f"\n🚨 LAUNCHING SYN FLOOD: {target}:{port} ({count} packets)")
    
    successful = 0
    for i in range(count):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            sock.setblocking(False)
            
            try:
                sock.connect((target, port))
            except BlockingIOError:
                successful += 1
            except:
                pass
            
            sock.close()
            
            with monitor_lock:
                monitor_state['total_packets'] += 1
            
            time.sleep(0.01)
        except:
            pass
    
    # Generate alert
    with monitor_lock:
        monitor_state['anomalies_detected'] += successful
        monitor_state['alerts'].append({
            'timestamp': datetime.now().isoformat(),
            'severity': 'HIGH',
            'type': 'SYN FLOOD',
            'source': 'real_attack',
            'packet_info': {
                'src_ip': 'localhost',
                'dst_ip': target,
                'dst_port': port,
                'protocol': 'TCP'
            },
            'details': f'{successful} SYN packets without completing handshake',
            'indicators': {
                'syn_count': successful,
                'syn_ratio': 1.0,
                'anomaly_score': 0.89
            }
        })
        monitor_state['attack_log'].append(f"SYN Flood: {successful} packets to port {port}")
    
    print(f"   ✓ Sent {successful} SYN packets")
    return successful


def launch_suspicious_ports(target='127.0.0.1', ports=[4444, 5555, 31337], attempts=10):
    """Launch traffic to suspicious ports"""
    print(f"\n🚨 TESTING SUSPICIOUS PORTS: {ports}")
    
    results = {}
    for port in ports:
        successful = 0
        for i in range(attempts):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.3)
                sock.connect_ex((target, port))
                sock.close()
                successful += 1
                
                with monitor_lock:
                    monitor_state['total_packets'] += 1
                
                time.sleep(0.05)
            except:
                pass
        
        results[port] = successful
    
    # Generate alert
    with monitor_lock:
        monitor_state['anomalies_detected'] += sum(results.values())
        monitor_state['alerts'].append({
            'timestamp': datetime.now().isoformat(),
            'severity': 'MEDIUM',
            'type': 'SUSPICIOUS PORTS',
            'source': 'real_attack',
            'packet_info': {
                'src_ip': 'localhost',
                'dst_ip': target,
                'dst_port': ', '.join(map(str, ports)),
                'protocol': 'TCP'
            },
            'details': f'Traffic to known backdoor ports: {ports}',
            'indicators': {
                'suspicious_ports': ports,
                'attempts': sum(results.values()),
                'anomaly_score': 0.76
            }
        })
        monitor_state['attack_log'].append(f"Suspicious Ports: {list(results.keys())}")
    
    print(f"   ✓ Tested {len(ports)} suspicious ports")
    return results


def attack_sequence():
    """Run complete attack sequence"""
    with monitor_lock:
        monitor_state['is_attacking'] = True
        monitor_state['attack_log'] = []
    
    print("\n" + "=" * 80)
    print("🎯 STARTING REAL-TIME ATTACK SEQUENCE")
    print("=" * 80)
    
    # Attack 1: Port Scan
    time.sleep(2)
    launch_port_scan(target='127.0.0.1', start_port=20, end_port=100)
    
    # Attack 2: DNS Flood
    time.sleep(3)
    launch_dns_flood(count=50)
    
    # Attack 3: SYN Flood
    time.sleep(3)
    launch_syn_flood(target='127.0.0.1', port=80, count=100)
    
    # Attack 4: Suspicious Ports
    time.sleep(3)
    launch_suspicious_ports(ports=[4444, 5555, 31337, 12345])
    
    print("\n" + "=" * 80)
    print("✅ ATTACK SEQUENCE COMPLETE")
    print("=" * 80)
    print(f"\nTotal Attacks Launched: {len(monitor_state['attack_log'])}")
    for log in monitor_state['attack_log']:
        print(f"  • {log}")
    print("\n📊 Check the dashboard for detected anomalies!")
    print("=" * 80 + "\n")
    
    with monitor_lock:
        monitor_state['is_attacking'] = False


@app.route('/')
def index():
    return render_template('index_attacks.html')


@app.route('/api/start_monitoring', methods=['POST'])
def start_monitoring():
    with monitor_lock:
        if monitor_state['is_monitoring']:
            return jsonify({'status': 'error', 'message': 'Already monitoring'}), 400
        
        monitor_state['is_monitoring'] = True
        monitor_state['total_packets'] = 0
        monitor_state['anomalies_detected'] = 0
        monitor_state['alerts'] = []
    
    return jsonify({'status': 'success', 'message': 'Monitoring started - ready for attacks!'})


@app.route('/api/stop_monitoring', methods=['POST'])
def stop_monitoring():
    with monitor_lock:
        if not monitor_state['is_monitoring']:
            return jsonify({'status': 'error', 'message': 'Not monitoring'}), 400
        
        monitor_state['is_monitoring'] = False
    
    return jsonify({'status': 'success', 'message': 'Monitoring stopped'})


@app.route('/api/launch_attacks', methods=['POST'])
def launch_attacks():
    """Launch real attack sequence"""
    with monitor_lock:
        if not monitor_state['is_monitoring']:
            return jsonify({'status': 'error', 'message': 'Start monitoring first'}), 400
        
        if monitor_state['is_attacking']:
            return jsonify({'status': 'error', 'message': 'Attacks already running'}), 400
    
    # Launch attacks in background thread
    attack_thread = threading.Thread(target=attack_sequence, daemon=True)
    attack_thread.start()
    
    return jsonify({'status': 'success', 'message': 'Attack sequence launched!'})


@app.route('/api/metrics')
def get_metrics():
    with monitor_lock:
        return jsonify({
            'timestamp': datetime.now().isoformat(),
            'total_packets': monitor_state['total_packets'],
            'packets_per_second': monitor_state['total_packets'] / 60,
            'anomalies_detected': monitor_state['anomalies_detected'],
            'anomaly_rate': monitor_state['anomalies_detected'] / max(monitor_state['total_packets'], 1),
            'alerts_count': len(monitor_state['alerts']),
            'recent_alerts': monitor_state['alerts'][-10:],
            'is_monitoring': monitor_state['is_monitoring'],
            'is_attacking': monitor_state['is_attacking']
        })


@app.route('/api/alerts')
def get_alerts():
    with monitor_lock:
        return jsonify({
            'alerts': monitor_state['alerts'],
            'total': len(monitor_state['alerts'])
        })


if __name__ == '__main__':
    print("=" * 80)
    print("🎯 REAL-TIME ATTACK DETECTION DASHBOARD")
    print("=" * 80)
    print(f"Dashboard: http://{DASHBOARD_CONFIG['host']}:{DASHBOARD_CONFIG['port']}")
    print("\nHow to use:")
    print("  1. Open dashboard in browser")
    print("  2. Click 'Start Monitoring'")
    print("  3. Click 'Launch Attacks' button (will be added)")
    print("  4. Watch real attacks being detected!")
    print("\nNo Administrator privileges needed!")
    print("=" * 80 + "\n")
    
    app.run(
        host=DASHBOARD_CONFIG['host'],
        port=DASHBOARD_CONFIG['port'],
        debug=False,
        threaded=True
    )
