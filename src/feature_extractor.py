"""
Network Traffic Feature Extraction Module
Extracts statistical and behavioral features from network packets for anomaly detection
"""

import numpy as np
import pandas as pd
from collections import Counter, defaultdict
from datetime import datetime
from typing import List, Dict, Any
import math


class NetworkFeatureExtractor:
    """Extract features from network traffic for anomaly detection"""
    
    def __init__(self, window_size: int = 100):
        """
        Initialize feature extractor
        
        Args:
            window_size: Number of packets to analyze in each window
        """
        self.window_size = window_size
        self.packet_buffer = []
        
    def extract_packet_features(self, packet: Dict[str, Any]) -> Dict[str, float]:
        """
        Extract features from a single packet
        
        Args:
            packet: Dictionary containing packet information
            
        Returns:
            Dictionary of extracted features
        """
        features = {}
        
        # Basic packet features
        features['packet_size'] = packet.get('length', 0)
        features['protocol'] = self._encode_protocol(packet.get('protocol', 'OTHER'))
        features['src_port'] = packet.get('src_port', 0)
        features['dst_port'] = packet.get('dst_port', 0)
        features['flags'] = packet.get('flags', 0)
        
        # Time-based features
        features['timestamp'] = packet.get('timestamp', 0)
        
        # Payload features (if available)
        features['payload_size'] = packet.get('payload_size', 0)
        features['header_size'] = features['packet_size'] - features['payload_size']
        
        return features
    
    def extract_flow_features(self, packets: List[Dict[str, Any]]) -> Dict[str, float]:
        """
        Extract statistical features from a flow of packets
        
        Args:
            packets: List of packet dictionaries
            
        Returns:
            Dictionary of flow-level features
        """
        if not packets:
            return self._get_empty_features()
        
        features = {}
        
        # Packet size statistics
        sizes = [p.get('length', 0) for p in packets]
        features['size_mean'] = np.mean(sizes)
        features['size_std'] = np.std(sizes)
        features['size_min'] = np.min(sizes)
        features['size_max'] = np.max(sizes)
        features['size_median'] = np.median(sizes)
        features['size_variance'] = np.var(sizes)
        
        # Inter-arrival time statistics
        timestamps = [p.get('timestamp', 0) for p in packets]
        if len(timestamps) > 1:
            inter_arrival = np.diff(timestamps)
            features['iat_mean'] = np.mean(inter_arrival)
            features['iat_std'] = np.std(inter_arrival)
            features['iat_min'] = np.min(inter_arrival)
            features['iat_max'] = np.max(inter_arrival)
        else:
            features['iat_mean'] = 0
            features['iat_std'] = 0
            features['iat_min'] = 0
            features['iat_max'] = 0
        
        # Protocol distribution
        protocols = [p.get('protocol', 'OTHER') for p in packets]
        protocol_counts = Counter(protocols)
        total_packets = len(packets)
        
        features['tcp_ratio'] = protocol_counts.get('TCP', 0) / total_packets
        features['udp_ratio'] = protocol_counts.get('UDP', 0) / total_packets
        features['icmp_ratio'] = protocol_counts.get('ICMP', 0) / total_packets
        features['other_ratio'] = sum(v for k, v in protocol_counts.items() 
                                      if k not in ['TCP', 'UDP', 'ICMP']) / total_packets
        
        # Port statistics
        src_ports = [p.get('src_port', 0) for p in packets if p.get('src_port', 0) > 0]
        dst_ports = [p.get('dst_port', 0) for p in packets if p.get('dst_port', 0) > 0]
        
        features['unique_src_ports'] = len(set(src_ports))
        features['unique_dst_ports'] = len(set(dst_ports))
        features['port_scan_indicator'] = 1 if features['unique_dst_ports'] > 20 else 0
        
        # Suspicious port usage
        suspicious_ports = {4444, 5555, 6666, 7777, 8888, 9999, 31337, 12345, 54321}
        features['suspicious_port_count'] = sum(1 for p in dst_ports if p in suspicious_ports)
        
        # Flow direction features
        features['total_packets'] = len(packets)
        features['packet_rate'] = len(packets) / (timestamps[-1] - timestamps[0] + 1e-6)
        
        # Payload statistics
        payload_sizes = [p.get('payload_size', 0) for p in packets]
        features['payload_mean'] = np.mean(payload_sizes)
        features['payload_std'] = np.std(payload_sizes)
        features['payload_ratio'] = np.mean([ps / (p.get('length', 1)) 
                                             for p, ps in zip(packets, payload_sizes)])
        
        # DNS-specific features (for DNS tunneling detection)
        dns_packets = [p for p in packets if p.get('dst_port') == 53 or p.get('src_port') == 53]
        features['dns_query_rate'] = len(dns_packets) / (timestamps[-1] - timestamps[0] + 1e-6)
        features['dns_ratio'] = len(dns_packets) / total_packets
        
        # Entropy-based features
        features['size_entropy'] = self._calculate_entropy(sizes)
        features['port_entropy'] = self._calculate_entropy(dst_ports) if dst_ports else 0
        
        # Burst detection
        features['burst_score'] = self._calculate_burst_score(timestamps)
        
        # Flag distribution (for TCP)
        tcp_packets = [p for p in packets if p.get('protocol') == 'TCP']
        if tcp_packets:
            flags = [p.get('flags', 0) for p in tcp_packets]
            features['syn_ratio'] = sum(1 for f in flags if f & 0x02) / len(tcp_packets)
            features['fin_ratio'] = sum(1 for f in flags if f & 0x01) / len(tcp_packets)
            features['rst_ratio'] = sum(1 for f in flags if f & 0x04) / len(tcp_packets)
            features['psh_ratio'] = sum(1 for f in flags if f & 0x08) / len(tcp_packets)
        else:
            features['syn_ratio'] = 0
            features['fin_ratio'] = 0
            features['rst_ratio'] = 0
            features['psh_ratio'] = 0
        
        return features
    
    def _encode_protocol(self, protocol: str) -> int:
        """Encode protocol as integer"""
        protocol_map = {
            'TCP': 6,
            'UDP': 17,
            'ICMP': 1,
            'DNS': 53,
            'HTTP': 80,
            'HTTPS': 443,
            'OTHER': 0
        }
        return protocol_map.get(protocol.upper(), 0)
    
    def _calculate_entropy(self, values: List[float]) -> float:
        """Calculate Shannon entropy of a list of values"""
        if not values:
            return 0.0
        
        value_counts = Counter(values)
        total = len(values)
        entropy = 0.0
        
        for count in value_counts.values():
            probability = count / total
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _calculate_burst_score(self, timestamps: List[float]) -> float:
        """
        Calculate burst score based on packet timing
        Higher score indicates bursty traffic
        """
        if len(timestamps) < 2:
            return 0.0
        
        inter_arrival = np.diff(timestamps)
        if len(inter_arrival) == 0:
            return 0.0
        
        mean_iat = np.mean(inter_arrival)
        std_iat = np.std(inter_arrival)
        
        if mean_iat == 0:
            return 0.0
        
        # Coefficient of variation as burst indicator
        burst_score = std_iat / mean_iat if mean_iat > 0 else 0
        return min(burst_score, 10.0)  # Cap at 10
    
    def _get_empty_features(self) -> Dict[str, float]:
        """Return dictionary of features with zero values"""
        return {
            'size_mean': 0, 'size_std': 0, 'size_min': 0, 'size_max': 0,
            'size_median': 0, 'size_variance': 0,
            'iat_mean': 0, 'iat_std': 0, 'iat_min': 0, 'iat_max': 0,
            'tcp_ratio': 0, 'udp_ratio': 0, 'icmp_ratio': 0, 'other_ratio': 0,
            'unique_src_ports': 0, 'unique_dst_ports': 0, 'port_scan_indicator': 0,
            'suspicious_port_count': 0, 'total_packets': 0, 'packet_rate': 0,
            'payload_mean': 0, 'payload_std': 0, 'payload_ratio': 0,
            'dns_query_rate': 0, 'dns_ratio': 0,
            'size_entropy': 0, 'port_entropy': 0, 'burst_score': 0,
            'syn_ratio': 0, 'fin_ratio': 0, 'rst_ratio': 0, 'psh_ratio': 0
        }
    
    def process_packet_stream(self, packets: List[Dict[str, Any]]) -> pd.DataFrame:
        """
        Process a stream of packets and extract features in windows
        
        Args:
            packets: List of packet dictionaries
            
        Returns:
            DataFrame with extracted features for each window
        """
        features_list = []
        
        for i in range(0, len(packets), self.window_size):
            window = packets[i:i + self.window_size]
            if len(window) >= 10:  # Minimum packets for meaningful analysis
                features = self.extract_flow_features(window)
                features['window_start'] = i
                features['window_end'] = i + len(window)
                features_list.append(features)
        
        return pd.DataFrame(features_list)
