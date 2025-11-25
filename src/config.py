"""
Configuration module for Network Anomaly Detection System
Centralized settings for models, monitoring, and dashboard
"""

import os
from pathlib import Path

# Base directories
BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"

# Create directories if they don't exist
for directory in [DATA_DIR, MODELS_DIR, LOGS_DIR, REPORTS_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Network Monitoring Configuration
NETWORK_CONFIG = {
    "interface": None,  # None = auto-detect, or specify like "eth0", "Wi-Fi"
    "capture_filter": "",  # BPF filter, e.g., "tcp or udp"
    "packet_count": 1000,  # Number of packets to analyze per batch
    "timeout": 60,  # Capture timeout in seconds
    "promiscuous_mode": False,  # Set to True for monitoring all network traffic
}

# Feature Extraction Configuration
FEATURE_CONFIG = {
    "window_size": 100,  # Number of packets per analysis window
    "time_window": 10,  # Time window in seconds
    "extract_payload": False,  # Extract payload features (privacy concern)
    "protocol_whitelist": ["TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS"],
}

# Anomaly Detection Model Parameters
MODEL_CONFIG = {
    "isolation_forest": {
        "n_estimators": 100,
        "contamination": 0.1,  # Expected proportion of anomalies
        "max_samples": "auto",
        "random_state": 42,
    },
    "autoencoder": {
        "encoding_dim": 8,
        "hidden_layers": [32, 16],
        "epochs": 50,
        "batch_size": 32,
        "learning_rate": 0.001,
        "validation_split": 0.2,
    },
    "random_forest": {
        "n_estimators": 100,
        "max_depth": 10,
        "min_samples_split": 5,
        "random_state": 42,
    },
}

# Anomaly Detection Thresholds
THRESHOLD_CONFIG = {
    "isolation_forest_threshold": -0.5,  # Anomaly score threshold
    "autoencoder_threshold": 0.05,  # Reconstruction error threshold
    "random_forest_threshold": 0.7,  # Probability threshold
    "ensemble_threshold": 0.6,  # Combined score threshold
    "alert_threshold": 0.8,  # Threshold for generating alerts
}

# Phishing Attack Patterns
PHISHING_PATTERNS = {
    "suspicious_ports": [
        4444, 5555, 6666, 7777, 8888, 9999,  # Common backdoor ports
        31337, 12345, 54321,  # Known trojan ports
    ],
    "dns_tunnel_indicators": {
        "max_subdomain_length": 50,
        "max_query_rate": 100,  # Queries per minute
        "entropy_threshold": 3.5,  # Shannon entropy
    },
    "port_scan_indicators": {
        "unique_ports_threshold": 20,  # Unique ports in time window
        "time_window": 60,  # Seconds
    },
    "data_exfiltration": {
        "upload_threshold_mb": 100,  # MB uploaded in time window
        "time_window": 300,  # Seconds
    },
}

# Dashboard Configuration
DASHBOARD_CONFIG = {
    "host": "127.0.0.1",
    "port": 5000,
    "debug": True,
    "update_interval": 5,  # Seconds between dashboard updates
    "max_alerts_display": 50,
    "chart_history_points": 100,
}

# Logging Configuration
LOGGING_CONFIG = {
    "level": "INFO",  # DEBUG, INFO, WARNING, ERROR, CRITICAL
    "format": "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan> - <level>{message}</level>",
    "rotation": "100 MB",
    "retention": "30 days",
    "log_file": LOGS_DIR / "anomaly_detection.log",
}

# Training Configuration
TRAINING_CONFIG = {
    "train_test_split": 0.8,
    "validation_split": 0.2,
    "cross_validation_folds": 5,
    "random_state": 42,
    "save_models": True,
    "model_versioning": True,
}

# Real-time Monitoring
MONITORING_CONFIG = {
    "enable_real_time": True,
    "buffer_size": 10000,  # Maximum packets in buffer
    "processing_interval": 5,  # Seconds between processing batches
    "alert_cooldown": 60,  # Seconds before re-alerting same pattern
    "save_anomalies": True,
    "anomaly_pcap_dir": DATA_DIR / "anomalies",
}

# Create anomaly storage directory
MONITORING_CONFIG["anomaly_pcap_dir"].mkdir(parents=True, exist_ok=True)

# Model file paths
MODEL_PATHS = {
    "isolation_forest": MODELS_DIR / "isolation_forest.joblib",
    "autoencoder": MODELS_DIR / "autoencoder.h5",
    "random_forest": MODELS_DIR / "random_forest.joblib",
    "scaler": MODELS_DIR / "scaler.joblib",
}

# Data file paths
DATA_PATHS = {
    "training_data": DATA_DIR / "training_data.csv",
    "test_data": DATA_DIR / "test_data.csv",
    "live_capture": DATA_DIR / "live_capture.pcap",
    "alerts": DATA_DIR / "alerts.json",
}
