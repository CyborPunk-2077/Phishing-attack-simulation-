"""
Real-time Network Traffic Capture Module
Captures and processes live network packets for anomaly detection
"""

import pyshark
import time
import threading
from datetime import datetime
from typing import List, Dict, Any, Optional, Callable
from collections import deque
from loguru import logger
import json
from pathlib import Path

from config import (
    NETWORK_CONFIG, 
    MONITORING_CONFIG, 
    DATA_PATHS,
    LOGS_DIR
)


class NetworkCapture:
    """Capture and process live network traffic"""
    
    def __init__(self, interface: Optional[str] = None, callback: Optional[Callable] = None):
        """
        Initialize network capture
        
        Args:
            interface: Network interface to capture from (None = auto-detect)
            callback: Function to call with captured packets
        """
        self.interface = interface or NETWORK_CONFIG["interface"]
        self.callback = callback
        self.packet_buffer = deque(maxlen=MONITORING_CONFIG["buffer_size"])
        self.is_capturing = False
        self.capture_thread = None
        self.stats = {
            "total_packets": 0,
            "tcp_packets": 0,
            "udp_packets": 0,
            "icmp_packets": 0,
            "other_packets": 0,
            "start_time": None,
            "last_packet_time": None
        }
        
        # Setup logging
        logger.add(
            LOGS_DIR / "network_capture.log",
            rotation="100 MB",
            retention="30 days",
            level="INFO"
        )
        
    def start_capture(self, packet_count: Optional[int] = None, timeout: Optional[int] = None):
        """
        Start capturing network traffic
        
        Args:
            packet_count: Number of packets to capture (None = continuous)
            timeout: Capture timeout in seconds (None = no timeout)
        """
        if self.is_capturing:
            logger.warning("Capture already in progress")
            return
        
        self.is_capturing = True
        self.stats["start_time"] = datetime.now()
        
        logger.info(f"Starting network capture on interface: {self.interface or 'auto'}")
        
        # Start capture in separate thread
        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            args=(packet_count, timeout),
            daemon=True
        )
        self.capture_thread.start()
        
    def stop_capture(self):
        """Stop network capture"""
        if not self.is_capturing:
            logger.warning("No capture in progress")
            return
        
        self.is_capturing = False
        if self.capture_thread:
            self.capture_thread.join(timeout=5)
        
        logger.info(f"Capture stopped. Total packets: {self.stats['total_packets']}")
        
    def _capture_loop(self, packet_count: Optional[int], timeout: Optional[int]):
        """Main capture loop"""
        try:
            # Create live capture
            capture = pyshark.LiveCapture(
                interface=self.interface,
                bpf_filter=NETWORK_CONFIG.get("capture_filter", "")
            )
            
            start_time = time.time()
            packets_captured = 0
            
            for packet in capture.sniff_continuously():
                if not self.is_capturing:
                    break
                
                # Check timeout
                if timeout and (time.time() - start_time) > timeout:
                    logger.info(f"Capture timeout reached: {timeout}s")
                    break
                
                # Check packet count
                if packet_count and packets_captured >= packet_count:
                    logger.info(f"Packet count reached: {packet_count}")
                    break
                
                # Process packet
                parsed_packet = self._parse_packet(packet)
                if parsed_packet:
                    self.packet_buffer.append(parsed_packet)
                    self._update_stats(parsed_packet)
                    
                    # Call callback if provided
                    if self.callback:
                        try:
                            self.callback(parsed_packet)
                        except Exception as e:
                            logger.error(f"Callback error: {e}")
                    
                    packets_captured += 1
                    
                    # Log progress
                    if packets_captured % 1000 == 0:
                        logger.info(f"Captured {packets_captured} packets")
            
            capture.close()
            
        except Exception as e:
            logger.error(f"Capture error: {e}")
        finally:
            self.is_capturing = False
            
    def _parse_packet(self, packet) -> Optional[Dict[str, Any]]:
        """
        Parse pyshark packet into dictionary format
        
        Args:
            packet: PyShark packet object
            
        Returns:
            Dictionary with packet information
        """
        try:
            parsed = {
                "timestamp": float(packet.sniff_timestamp),
                "length": int(packet.length),
                "protocol": "OTHER",
                "src_ip": None,
                "dst_ip": None,
                "src_port": 0,
                "dst_port": 0,
                "flags": 0,
                "payload_size": 0
            }
            
            # IP layer
            if hasattr(packet, 'ip'):
                parsed["src_ip"] = packet.ip.src
                parsed["dst_ip"] = packet.ip.dst
                parsed["protocol"] = packet.ip.proto
                
            # TCP layer
            if hasattr(packet, 'tcp'):
                parsed["protocol"] = "TCP"
                parsed["src_port"] = int(packet.tcp.srcport)
                parsed["dst_port"] = int(packet.tcp.dstport)
                
                # Parse TCP flags
                flags = 0
                if hasattr(packet.tcp, 'flags'):
                    flags_str = packet.tcp.flags
                    if 'S' in str(flags_str): flags |= 0x02  # SYN
                    if 'F' in str(flags_str): flags |= 0x01  # FIN
                    if 'R' in str(flags_str): flags |= 0x04  # RST
                    if 'P' in str(flags_str): flags |= 0x08  # PSH
                    if 'A' in str(flags_str): flags |= 0x10  # ACK
                parsed["flags"] = flags
                
                # Payload size
                if hasattr(packet.tcp, 'payload'):
                    parsed["payload_size"] = len(packet.tcp.payload.replace(':', '')) // 2
                    
            # UDP layer
            elif hasattr(packet, 'udp'):
                parsed["protocol"] = "UDP"
                parsed["src_port"] = int(packet.udp.srcport)
                parsed["dst_port"] = int(packet.udp.dstport)
                
                if hasattr(packet.udp, 'payload'):
                    parsed["payload_size"] = len(packet.udp.payload.replace(':', '')) // 2
                    
            # ICMP layer
            elif hasattr(packet, 'icmp'):
                parsed["protocol"] = "ICMP"
                
            # DNS layer
            if hasattr(packet, 'dns'):
                parsed["protocol"] = "DNS"
                if hasattr(packet.dns, 'qry_name'):
                    parsed["dns_query"] = packet.dns.qry_name
                    
            return parsed
            
        except Exception as e:
            logger.debug(f"Error parsing packet: {e}")
            return None
            
    def _update_stats(self, packet: Dict[str, Any]):
        """Update capture statistics"""
        self.stats["total_packets"] += 1
        self.stats["last_packet_time"] = datetime.now()
        
        protocol = packet.get("protocol", "OTHER")
        if protocol == "TCP":
            self.stats["tcp_packets"] += 1
        elif protocol == "UDP":
            self.stats["udp_packets"] += 1
        elif protocol == "ICMP":
            self.stats["icmp_packets"] += 1
        else:
            self.stats["other_packets"] += 1
            
    def get_packets(self, count: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Get captured packets from buffer
        
        Args:
            count: Number of packets to retrieve (None = all)
            
        Returns:
            List of packet dictionaries
        """
        if count is None:
            return list(self.packet_buffer)
        else:
            return list(self.packet_buffer)[-count:]
            
    def clear_buffer(self):
        """Clear packet buffer"""
        self.packet_buffer.clear()
        logger.info("Packet buffer cleared")
        
    def get_stats(self) -> Dict[str, Any]:
        """Get capture statistics"""
        stats = self.stats.copy()
        
        if stats["start_time"]:
            duration = (datetime.now() - stats["start_time"]).total_seconds()
            stats["duration_seconds"] = duration
            stats["packets_per_second"] = stats["total_packets"] / duration if duration > 0 else 0
        
        return stats
        
    def save_packets(self, filepath: Optional[Path] = None, format: str = "json"):
        """
        Save captured packets to file
        
        Args:
            filepath: Path to save file (None = use default)
            format: File format ('json' or 'csv')
        """
        if filepath is None:
            filepath = DATA_PATHS["live_capture"].with_suffix(f".{format}")
        
        packets = self.get_packets()
        
        if format == "json":
            with open(filepath, 'w') as f:
                json.dump(packets, f, indent=2, default=str)
        elif format == "csv":
            import pandas as pd
            df = pd.DataFrame(packets)
            df.to_csv(filepath, index=False)
        
        logger.info(f"Saved {len(packets)} packets to {filepath}")
        
    @staticmethod
    def get_available_interfaces() -> List[str]:
        """Get list of available network interfaces"""
        try:
            import psutil
            interfaces = psutil.net_if_addrs().keys()
            return list(interfaces)
        except Exception as e:
            logger.error(f"Error getting interfaces: {e}")
            return []


class PacketAnalyzer:
    """Analyze packets for phishing indicators"""
    
    def __init__(self):
        self.dns_queries = deque(maxlen=1000)
        self.port_scans = {}
        self.data_transfers = {}
        
    def analyze_packet(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze packet for suspicious patterns
        
        Args:
            packet: Packet dictionary
            
        Returns:
            Dictionary with analysis results
        """
        indicators = {
            "suspicious_port": False,
            "dns_tunnel_suspect": False,
            "port_scan_suspect": False,
            "data_exfiltration_suspect": False,
            "risk_score": 0.0
        }
        
        # Check for suspicious ports
        dst_port = packet.get("dst_port", 0)
        if dst_port in {4444, 5555, 6666, 7777, 8888, 9999, 31337, 12345, 54321}:
            indicators["suspicious_port"] = True
            indicators["risk_score"] += 0.3
            
        # DNS tunneling detection
        if packet.get("protocol") == "DNS" and "dns_query" in packet:
            self.dns_queries.append({
                "query": packet["dns_query"],
                "timestamp": packet["timestamp"]
            })
            
            # Check for high entropy domain names
            query = packet["dns_query"]
            if len(query) > 50 or self._calculate_entropy(query) > 3.5:
                indicators["dns_tunnel_suspect"] = True
                indicators["risk_score"] += 0.4
                
        # Port scan detection
        src_ip = packet.get("src_ip")
        if src_ip:
            if src_ip not in self.port_scans:
                self.port_scans[src_ip] = set()
            self.port_scans[src_ip].add(dst_port)
            
            if len(self.port_scans[src_ip]) > 20:
                indicators["port_scan_suspect"] = True
                indicators["risk_score"] += 0.5
                
        return indicators
        
    def _calculate_entropy(self, string: str) -> float:
        """Calculate Shannon entropy of a string"""
        import math
        from collections import Counter
        
        if not string:
            return 0.0
        
        counts = Counter(string)
        length = len(string)
        entropy = 0.0
        
        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
