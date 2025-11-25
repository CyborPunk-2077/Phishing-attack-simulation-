"""
Alternative Dashboard with Simulated Packet Injection
Works without Administrator privileges by simulating packet capture
"""

from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import sys
from pathlib import Path
import threading
import time
from datetime import datetime
import random
import numpy as np

# Add src to path
sys.path.append(str(Path(__file__).parent / "src"))

from src.feature_extractor import NetworkFeatureExtractor
from src.anomaly_detector import AnomalyDetector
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
    'total_packets': 0,
    'anomalies_detected': 0,
    'alerts': [],
    'packet_buffer': [],
    'detector': None
}
monitor_lock = threading.Lock()
monitor_thread = None


def generate_packet(attack_type=None):
    """Generate simulated packet"""
    if attack_type == 'port_scan':
        return {
            'timestamp': time.time(),
            'length': 60,
            'protocol': 'TCP',
            'src_ip': '192.168.1.200',
            'dst_ip': '192.168.1.10',
            'src_port': random.randint(1024, 65535),
            'dst_port': random.randint(20, 100),
            'flags': 0x02,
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
    else:  # Normal traffic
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


def monitoring_loop():
    """Simulated monitoring loop"""
    global monitor_state
    
    phase = 0
    
    while True:
        with monitor_lock:
            if not monitor_state['is_monitoring']:
                break
        
        # Generate traffic based on phase
        phase = (monitor_state['total_packets'] // 100) % 4
        
        if phase == 0:
            # Normal traffic
            for _ in range(20):
                packet = generate_packet()
                with monitor_lock:
                    monitor_state['packet_buffer'].append(packet)
                    monitor_state['total_packets'] += 1
                time.sleep(0.05)
                
        elif phase == 1:
            # Port scan attack
            for _ in range(30):
                packet = generate_packet('port_scan')
                with monitor_lock:
                    monitor_state['packet_buffer'].append(packet)
                    monitor_state['total_packets'] += 1
                time.sleep(0.02)
            
            # Generate alert
            with monitor_lock:
                monitor_state['anomalies_detected'] += 30
                monitor_state['alerts'].append({
                    'timestamp': datetime.now().isoformat(),
                    'severity': 'CRITICAL',
                    'source': 'ml_detection',
                    'packet_info': {
                        'src_ip': '192.168.1.200',
                        'dst_ip': '192.168.1.10',
                        'protocol': 'TCP'
                    },
                    'indicators': {'anomaly_score': 0.95}
                })
                
        elif phase == 2:
            # DNS tunneling
            for _ in range(25):
                packet = generate_packet('dns_tunnel')
                with monitor_lock:
                    monitor_state['packet_buffer'].append(packet)
                    monitor_state['total_packets'] += 1
                time.sleep(0.03)
            
            with monitor_lock:
                monitor_state['anomalies_detected'] += 20
                monitor_state['alerts'].append({
                    'timestamp': datetime.now().isoformat(),
                    'severity': 'HIGH',
                    'source': 'ml_detection',
                    'packet_info': {
                        'src_ip': '192.168.1.45',
                        'dst_ip': '8.8.8.8',
                        'protocol': 'DNS'
                    },
                    'indicators': {'anomaly_score': 0.87}
                })
                
        elif phase == 3:
            # Suspicious ports
            for _ in range(15):
                packet = generate_packet('suspicious_port')
                with monitor_lock:
                    monitor_state['packet_buffer'].append(packet)
                    monitor_state['total_packets'] += 1
                time.sleep(0.04)
            
            with monitor_lock:
                monitor_state['anomalies_detected'] += 12
                monitor_state['alerts'].append({
                    'timestamp': datetime.now().isoformat(),
                    'severity': 'MEDIUM',
                    'source': 'pattern_analysis',
                    'packet_info': {
                        'src_ip': '192.168.1.33',
                        'dst_ip': '10.0.1.100',
                        'dst_port': 4444,
                        'protocol': 'TCP'
                    },
                    'indicators': {'risk_score': 0.72}
                })
        
        time.sleep(2)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/start_monitoring', methods=['POST'])
def start_monitoring():
    global monitor_thread
    
    with monitor_lock:
        if monitor_state['is_monitoring']:
            return jsonify({'status': 'error', 'message': 'Already monitoring'}), 400
        
        monitor_state['is_monitoring'] = True
        monitor_state['total_packets'] = 0
        monitor_state['anomalies_detected'] = 0
        monitor_state['alerts'] = []
        monitor_state['packet_buffer'] = []
    
    monitor_thread = threading.Thread(target=monitoring_loop, daemon=True)
    monitor_thread.start()
    
    return jsonify({'status': 'success', 'message': 'Monitoring started'})


@app.route('/api/stop_monitoring', methods=['POST'])
def stop_monitoring():
    with monitor_lock:
        if not monitor_state['is_monitoring']:
            return jsonify({'status': 'error', 'message': 'Not monitoring'}), 400
        
        monitor_state['is_monitoring'] = False
    
    return jsonify({'status': 'success', 'message': 'Monitoring stopped'})


@app.route('/api/metrics')
def get_metrics():
    with monitor_lock:
        duration = time.time() - (monitor_state.get('start_time', time.time()) or time.time())
        
        return jsonify({
            'timestamp': datetime.now().isoformat(),
            'total_packets': monitor_state['total_packets'],
            'packets_per_second': monitor_state['total_packets'] / max(duration, 1),
            'anomalies_detected': monitor_state['anomalies_detected'],
            'anomaly_rate': monitor_state['anomalies_detected'] / max(monitor_state['total_packets'], 1),
            'alerts_count': len(monitor_state['alerts']),
            'recent_alerts': monitor_state['alerts'][-10:],
            'buffer_size': len(monitor_state['packet_buffer']),
            'is_monitoring': monitor_state['is_monitoring']
        })


@app.route('/api/alerts')
def get_alerts():
    count = request.args.get('count', type=int)
    
    with monitor_lock:
        alerts = monitor_state['alerts']
        if count:
            alerts = alerts[-count:]
        
        return jsonify({'alerts': alerts, 'total': len(alerts)})


if __name__ == '__main__':
    print("=" * 80)
    print("Network Anomaly Detection Dashboard (NO ADMIN MODE)")
    print("=" * 80)
    print(f"Starting server at http://{DASHBOARD_CONFIG['host']}:{DASHBOARD_CONFIG['port']}")
    print("This version simulates packet capture - no Admin privileges needed!")
    print("Press Ctrl+C to stop")
    print("=" * 80)
    
    app.run(
        host=DASHBOARD_CONFIG['host'],
        port=DASHBOARD_CONFIG['port'],
        debug=False,
        threaded=True
    )
