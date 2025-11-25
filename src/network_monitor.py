"""
Real-time Network Monitoring System
Integrates capture, feature extraction, and anomaly detection
"""

import time
import threading
from datetime import datetime
from typing import Dict, List, Any, Optional
from collections import deque
import json
from pathlib import Path
from loguru import logger
import pandas as pd

from network_capture import NetworkCapture, PacketAnalyzer
from feature_extractor import NetworkFeatureExtractor
from anomaly_detector import AnomalyDetector
from config import (
    MONITORING_CONFIG,
    THRESHOLD_CONFIG,
    DATA_PATHS,
    LOGS_DIR
)


class NetworkMonitor:
    """Real-time network monitoring and anomaly detection system"""
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize network monitor
        
        Args:
            interface: Network interface to monitor
        """
        self.interface = interface
        self.capture = NetworkCapture(interface=interface, callback=self._packet_callback)
        self.feature_extractor = NetworkFeatureExtractor(
            window_size=MONITORING_CONFIG.get("processing_interval", 100)
        )
        self.packet_analyzer = PacketAnalyzer()
        self.anomaly_detector = AnomalyDetector()
        
        self.packet_buffer = deque(maxlen=MONITORING_CONFIG["buffer_size"])
        self.alerts = deque(maxlen=1000)
        self.stats = {
            "total_packets": 0,
            "anomalies_detected": 0,
            "alerts_generated": 0,
            "start_time": None,
            "last_analysis_time": None
        }
        
        self.is_monitoring = False
        self.analysis_thread = None
        self.last_alert_time = {}
        
        # Setup logging
        logger.add(
            LOGS_DIR / "network_monitor.log",
            rotation="100 MB",
            retention="30 days",
            level="INFO"
        )
        
        # Load trained models
        try:
            self.anomaly_detector.load_models()
            logger.info("Loaded pre-trained anomaly detection models")
        except Exception as e:
            logger.warning(f"Could not load models: {e}. Train models first.")
    
    def start_monitoring(self):
        """Start real-time network monitoring"""
        if self.is_monitoring:
            logger.warning("Monitoring already in progress")
            return
        
        self.is_monitoring = True
        self.stats["start_time"] = datetime.now()
        
        logger.info("Starting real-time network monitoring...")
        
        # Start packet capture
        self.capture.start_capture()
        
        # Start analysis thread
        self.analysis_thread = threading.Thread(
            target=self._analysis_loop,
            daemon=True
        )
        self.analysis_thread.start()
        
        logger.info("Network monitoring started successfully")
    
    def stop_monitoring(self):
        """Stop network monitoring"""
        if not self.is_monitoring:
            logger.warning("No monitoring in progress")
            return
        
        self.is_monitoring = False
        self.capture.stop_capture()
        
        if self.analysis_thread:
            self.analysis_thread.join(timeout=5)
        
        logger.info(f"Monitoring stopped. Total packets: {self.stats['total_packets']}, "
                   f"Anomalies: {self.stats['anomalies_detected']}")
    
    def _packet_callback(self, packet: Dict[str, Any]):
        """
        Callback for each captured packet
        
        Args:
            packet: Captured packet dictionary
        """
        self.packet_buffer.append(packet)
        self.stats["total_packets"] += 1
        
        # Quick pattern analysis
        indicators = self.packet_analyzer.analyze_packet(packet)
        
        # Generate immediate alert for high-risk patterns
        if indicators["risk_score"] > 0.7:
            self._generate_alert(packet, indicators, source="pattern_analysis")
    
    def _analysis_loop(self):
        """Main analysis loop for periodic batch processing"""
        while self.is_monitoring:
            try:
                time.sleep(MONITORING_CONFIG["processing_interval"])
                
                if len(self.packet_buffer) < 10:
                    continue
                
                # Get packets for analysis
                packets = list(self.packet_buffer)
                
                if not packets:
                    continue
                
                # Extract features
                features_df = self.feature_extractor.process_packet_stream(packets)
                
                if features_df.empty:
                    continue
                
                # Detect anomalies
                if self.anomaly_detector.is_trained:
                    results = self.anomaly_detector.predict(features_df)
                    
                    # Process anomalies
                    ensemble_predictions = results["ensemble_predictions"]
                    ensemble_scores = results["ensemble_scores"]
                    
                    for idx, (is_anomaly, score) in enumerate(zip(ensemble_predictions, ensemble_scores)):
                        if is_anomaly and score > THRESHOLD_CONFIG["alert_threshold"]:
                            # Get corresponding packets
                            window_start = features_df.iloc[idx]["window_start"]
                            window_end = features_df.iloc[idx]["window_end"]
                            anomaly_packets = packets[int(window_start):int(window_end)]
                            
                            # Generate alert
                            self._generate_alert(
                                anomaly_packets[0] if anomaly_packets else {},
                                {"anomaly_score": float(score)},
                                source="ml_detection",
                                details=features_df.iloc[idx].to_dict()
                            )
                            
                            self.stats["anomalies_detected"] += 1
                            
                            # Save anomalous packets
                            if MONITORING_CONFIG["save_anomalies"]:
                                self._save_anomaly_packets(anomaly_packets, score)
                
                self.stats["last_analysis_time"] = datetime.now()
                
            except Exception as e:
                logger.error(f"Analysis loop error: {e}")
    
    def _generate_alert(self, packet: Dict[str, Any], indicators: Dict[str, Any], 
                       source: str, details: Optional[Dict] = None):
        """
        Generate security alert
        
        Args:
            packet: Packet that triggered alert
            indicators: Suspicious indicators
            source: Alert source (pattern_analysis or ml_detection)
            details: Additional details
        """
        # Check alert cooldown
        alert_key = f"{packet.get('src_ip', 'unknown')}_{packet.get('dst_ip', 'unknown')}"
        current_time = time.time()
        
        if alert_key in self.last_alert_time:
            if current_time - self.last_alert_time[alert_key] < MONITORING_CONFIG["alert_cooldown"]:
                return  # Skip duplicate alert
        
        self.last_alert_time[alert_key] = current_time
        
        # Create alert
        alert = {
            "timestamp": datetime.now().isoformat(),
            "source": source,
            "severity": self._calculate_severity(indicators),
            "packet_info": {
                "src_ip": packet.get("src_ip"),
                "dst_ip": packet.get("dst_ip"),
                "src_port": packet.get("src_port"),
                "dst_port": packet.get("dst_port"),
                "protocol": packet.get("protocol"),
                "length": packet.get("length")
            },
            "indicators": indicators,
            "details": details or {}
        }
        
        self.alerts.append(alert)
        self.stats["alerts_generated"] += 1
        
        # Log alert
        logger.warning(f"ALERT: {alert['severity']} - {source} - "
                      f"{packet.get('src_ip')} -> {packet.get('dst_ip')}:{packet.get('dst_port')}")
        
        # Save alerts to file
        self._save_alerts()
    
    def _calculate_severity(self, indicators: Dict[str, Any]) -> str:
        """Calculate alert severity"""
        score = indicators.get("risk_score", 0) or indicators.get("anomaly_score", 0)
        
        if score > 0.9:
            return "CRITICAL"
        elif score > 0.7:
            return "HIGH"
        elif score > 0.5:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _save_anomaly_packets(self, packets: List[Dict[str, Any]], score: float):
        """Save anomalous packets for later analysis"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = MONITORING_CONFIG["anomaly_pcap_dir"] / f"anomaly_{timestamp}_{score:.3f}.json"
        
        with open(filename, 'w') as f:
            json.dump(packets, f, indent=2, default=str)
    
    def _save_alerts(self):
        """Save alerts to file"""
        alerts_list = list(self.alerts)
        with open(DATA_PATHS["alerts"], 'w') as f:
            json.dump(alerts_list, f, indent=2, default=str)
    
    def get_alerts(self, count: Optional[int] = None, severity: Optional[str] = None) -> List[Dict]:
        """
        Get recent alerts
        
        Args:
            count: Number of alerts to return
            severity: Filter by severity level
            
        Returns:
            List of alert dictionaries
        """
        alerts = list(self.alerts)
        
        if severity:
            alerts = [a for a in alerts if a["severity"] == severity]
        
        if count:
            alerts = alerts[-count:]
        
        return alerts
    
    def get_stats(self) -> Dict[str, Any]:
        """Get monitoring statistics"""
        stats = self.stats.copy()
        
        if stats["start_time"]:
            duration = (datetime.now() - stats["start_time"]).total_seconds()
            stats["duration_seconds"] = duration
            stats["packets_per_second"] = stats["total_packets"] / duration if duration > 0 else 0
            stats["anomaly_rate"] = stats["anomalies_detected"] / stats["total_packets"] if stats["total_packets"] > 0 else 0
        
        # Add capture stats
        stats["capture_stats"] = self.capture.get_stats()
        
        return stats
    
    def get_live_metrics(self) -> Dict[str, Any]:
        """Get live metrics for dashboard"""
        stats = self.get_stats()
        recent_alerts = self.get_alerts(count=10)
        
        # Calculate recent anomaly rate (last 100 packets)
        recent_packets = list(self.packet_buffer)[-100:]
        
        metrics = {
            "timestamp": datetime.now().isoformat(),
            "total_packets": stats["total_packets"],
            "packets_per_second": stats.get("packets_per_second", 0),
            "anomalies_detected": stats["anomalies_detected"],
            "anomaly_rate": stats.get("anomaly_rate", 0),
            "alerts_count": stats["alerts_generated"],
            "recent_alerts": recent_alerts,
            "buffer_size": len(self.packet_buffer),
            "is_monitoring": self.is_monitoring
        }
        
        return metrics


def main():
    """Main function for standalone monitoring"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Network Anomaly Detection Monitor")
    parser.add_argument("--interface", type=str, help="Network interface to monitor")
    parser.add_argument("--duration", type=int, default=300, help="Monitoring duration in seconds")
    
    args = parser.parse_args()
    
    # Create monitor
    monitor = NetworkMonitor(interface=args.interface)
    
    # Start monitoring
    monitor.start_monitoring()
    
    try:
        # Monitor for specified duration
        logger.info(f"Monitoring for {args.duration} seconds...")
        time.sleep(args.duration)
        
    except KeyboardInterrupt:
        logger.info("Monitoring interrupted by user")
    
    finally:
        # Stop monitoring
        monitor.stop_monitoring()
        
        # Print statistics
        stats = monitor.get_stats()
        logger.info(f"\nMonitoring Statistics:")
        logger.info(f"Total Packets: {stats['total_packets']}")
        logger.info(f"Anomalies Detected: {stats['anomalies_detected']}")
        logger.info(f"Alerts Generated: {stats['alerts_generated']}")
        logger.info(f"Anomaly Rate: {stats.get('anomaly_rate', 0):.2%}")


if __name__ == "__main__":
    main()
