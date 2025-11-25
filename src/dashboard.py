"""
Web Dashboard for Network Anomaly Detection
Real-time visualization and monitoring interface
"""

from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import sys
from pathlib import Path
import threading
import time
from datetime import datetime

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from network_monitor import NetworkMonitor
from config import DASHBOARD_CONFIG, DATA_PATHS

# Get the base directory (parent of src)
BASE_DIR = Path(__file__).parent.parent

app = Flask(__name__,
            template_folder=str(BASE_DIR / 'templates'),
            static_folder=str(BASE_DIR / 'static'))
CORS(app)

# Global monitor instance
monitor = None
monitor_lock = threading.Lock()


@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html')


@app.route('/api/start_monitoring', methods=['POST'])
def start_monitoring():
    """Start network monitoring"""
    global monitor
    
    try:
        data = request.get_json() or {}
        interface = data.get('interface', None)
        
        with monitor_lock:
            if monitor is None or not monitor.is_monitoring:
                monitor = NetworkMonitor(interface=interface)
                monitor.start_monitoring()
                return jsonify({
                    'status': 'success',
                    'message': 'Monitoring started',
                    'interface': interface or 'auto'
                })
            else:
                return jsonify({
                    'status': 'error',
                    'message': 'Monitoring already in progress'
                }), 400
                
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/stop_monitoring', methods=['POST'])
def stop_monitoring():
    """Stop network monitoring"""
    global monitor
    
    try:
        with monitor_lock:
            if monitor and monitor.is_monitoring:
                monitor.stop_monitoring()
                return jsonify({
                    'status': 'success',
                    'message': 'Monitoring stopped'
                })
            else:
                return jsonify({
                    'status': 'error',
                    'message': 'No monitoring in progress'
                }), 400
                
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/metrics')
def get_metrics():
    """Get current monitoring metrics"""
    global monitor
    
    try:
        with monitor_lock:
            if monitor:
                metrics = monitor.get_live_metrics()
                return jsonify(metrics)
            else:
                return jsonify({
                    'timestamp': datetime.now().isoformat(),
                    'total_packets': 0,
                    'packets_per_second': 0,
                    'anomalies_detected': 0,
                    'anomaly_rate': 0,
                    'alerts_count': 0,
                    'recent_alerts': [],
                    'buffer_size': 0,
                    'is_monitoring': False
                })
                
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/alerts')
def get_alerts():
    """Get alerts with optional filtering"""
    global monitor
    
    try:
        count = request.args.get('count', type=int)
        severity = request.args.get('severity', type=str)
        
        with monitor_lock:
            if monitor:
                alerts = monitor.get_alerts(count=count, severity=severity)
                return jsonify({
                    'alerts': alerts,
                    'total': len(alerts)
                })
            else:
                return jsonify({
                    'alerts': [],
                    'total': 0
                })
                
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/stats')
def get_stats():
    """Get detailed statistics"""
    global monitor
    
    try:
        with monitor_lock:
            if monitor:
                stats = monitor.get_stats()
                return jsonify(stats)
            else:
                return jsonify({
                    'total_packets': 0,
                    'anomalies_detected': 0,
                    'alerts_generated': 0,
                    'is_monitoring': False
                })
                
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/interfaces')
def get_interfaces():
    """Get available network interfaces"""
    try:
        from network_capture import NetworkCapture
        interfaces = NetworkCapture.get_available_interfaces()
        return jsonify({
            'interfaces': interfaces
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e),
            'interfaces': []
        }), 500


def main():
    """Run dashboard server"""
    print("=" * 80)
    print("Network Anomaly Detection Dashboard")
    print("=" * 80)
    print(f"Starting server at http://{DASHBOARD_CONFIG['host']}:{DASHBOARD_CONFIG['port']}")
    print("Press Ctrl+C to stop")
    print("=" * 80)
    
    app.run(
        host=DASHBOARD_CONFIG['host'],
        port=DASHBOARD_CONFIG['port'],
        debug=DASHBOARD_CONFIG['debug'],
        threaded=True
    )


if __name__ == '__main__':
    main()
