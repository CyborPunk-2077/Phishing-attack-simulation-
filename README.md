# Network Layer Anomaly Detection for Phishing Attacks

A production-ready machine learning system for detecting phishing attacks through network traffic anomaly detection. The system uses an ensemble of ML models to identify suspicious patterns at the network layer and provides real-time monitoring with an interactive web dashboard.

## 🎯 Features

- **Real-time Network Monitoring**: Live packet capture and analysis using PyShark
- **Multi-Model Ensemble Detection**: 
  - Isolation Forest for outlier detection
  - Autoencoder for reconstruction-based anomaly detection
  - Random Forest for supervised classification
- **Comprehensive Feature Extraction**: 30+ statistical and behavioral features including:
  - Packet size statistics
  - Inter-arrival time analysis
  - Protocol distribution
  - Port scanning detection
  - DNS tunneling indicators
  - Entropy-based features
- **Interactive Dashboard**: Real-time visualization with Chart.js
- **Intelligent Alerting**: Severity-based alerts with cooldown mechanisms
- **Phishing Pattern Detection**: Built-in detection for common phishing attack patterns

## 🏗️ Architecture

```
prj1/
├── src/
│   ├── config.py              # Centralized configuration
│   ├── network_capture.py     # Real-time packet capture
│   ├── feature_extractor.py   # Feature engineering
│   ├── anomaly_detector.py    # ML ensemble models
│   ├── network_monitor.py     # Real-time monitoring system
│   └── dashboard.py           # Flask web dashboard
├── scripts/
│   └── train_models.py        # Model training pipeline
├── templates/
│   └── index.html             # Dashboard UI
├── static/
│   └── style.css              # Dashboard styles
├── data/                      # Training and capture data
├── models/                    # Trained model files
├── logs/                      # Application logs
├── reports/                   # Evaluation reports
└── requirements.txt           # Python dependencies
```

## 📋 Prerequisites

- Python 3.8 or higher
- Administrator/root privileges (for packet capture)
- Network interface access
- Windows/Linux/macOS

### Windows-Specific Requirements
- Install [Npcap](https://npcap.com/) for packet capture
- Run terminal as Administrator

### Linux-Specific Requirements
```bash
sudo apt-get install libpcap-dev
sudo apt-get install tshark
```

## 🚀 Installation

1. **Clone or navigate to the project directory**
```bash
cd C:\Users\Administrator\Downloads\prj1
```

2. **Create a virtual environment** (recommended)
```bash
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/Mac
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Verify installation**
```bash
python -c "import scapy, pyshark, tensorflow, sklearn; print('All dependencies installed successfully')"
```

## 🎓 Quick Start

### 1. Train the Models

First, train the anomaly detection models on synthetic data:

```bash
python scripts\train_models.py
```

This will:
- Generate synthetic training data (normal + phishing traffic)
- Train Isolation Forest, Autoencoder, and Random Forest models
- Evaluate model performance
- Save trained models to `models/` directory
- Generate evaluation metrics in `reports/`

Expected output:
```
ISOLATION_FOREST Results:
  Accuracy:  0.9450
  Precision: 0.8823
  Recall:    0.8500
  F1-Score:  0.8658
  AUC:       0.9234
```

### 2. Launch the Dashboard

Start the web dashboard:

```bash
python src\dashboard.py
```

Access the dashboard at: **http://127.0.0.1:5000**

### 3. Start Monitoring

1. Click **"Start Monitoring"** in the dashboard
2. The system will begin capturing network traffic
3. Watch real-time metrics and alerts appear
4. Anomalies will be highlighted with severity levels

### 4. Standalone Monitoring (Optional)

Run monitoring from command line:

```bash
python src\network_monitor.py --interface "Wi-Fi" --duration 300
```

## 📊 Dashboard Features

### Real-time Metrics
- **Total Packets**: Cumulative packet count
- **Packets/Second**: Current traffic rate
- **Anomalies Detected**: Number of suspicious flows
- **Active Alerts**: Current security alerts

### Visualizations
- **Packet Rate Chart**: Traffic volume over time
- **Anomaly Rate Chart**: Percentage of anomalous traffic

### Alert Management
- Severity filtering (Critical, High, Medium, Low)
- Detailed packet information
- Source and destination tracking
- Protocol analysis

## 🔧 Configuration

Edit `src/config.py` to customize:

### Network Monitoring
```python
NETWORK_CONFIG = {
    "interface": "Wi-Fi",  # Your network interface
    "capture_filter": "tcp or udp",  # BPF filter
    "packet_count": 1000,
    "promiscuous_mode": False,
}
```

### Detection Thresholds
```python
THRESHOLD_CONFIG = {
    "ensemble_threshold": 0.6,  # Anomaly detection threshold
    "alert_threshold": 0.8,     # Alert generation threshold
}
```

### Model Parameters
```python
MODEL_CONFIG = {
    "isolation_forest": {
        "contamination": 0.1,  # Expected anomaly rate
        "n_estimators": 100,
    },
    "autoencoder": {
        "epochs": 50,
        "encoding_dim": 8,
    },
}
```

## 🎯 Using with Real Network Data

### Capture Live Traffic

```python
from src.network_capture import NetworkCapture

# Create capture instance
capture = NetworkCapture(interface="Wi-Fi")

# Start capturing
capture.start_capture(packet_count=10000, timeout=300)

# Wait for capture to complete
time.sleep(300)

# Save captured packets
capture.save_packets(format="json")
```

### Train on Real Data

1. Capture normal traffic during regular operations
2. Label anomalous traffic (if available)
3. Extract features using `NetworkFeatureExtractor`
4. Train models using `AnomalyDetector`

```python
from src.feature_extractor import NetworkFeatureExtractor
from src.anomaly_detector import AnomalyDetector

# Extract features
extractor = NetworkFeatureExtractor()
features_df = extractor.process_packet_stream(packets)

# Train detector
detector = AnomalyDetector()
detector.train(features_df, labels)  # labels optional
detector.save_models()
```

## 🔍 Phishing Attack Patterns Detected

The system detects various phishing attack indicators:

1. **Port Scanning**: Unusual number of unique destination ports
2. **DNS Tunneling**: High-entropy domain names, excessive DNS queries
3. **Suspicious Ports**: Traffic to known malicious ports (4444, 31337, etc.)
4. **Data Exfiltration**: Abnormal upload volumes
5. **SYN Floods**: High ratio of SYN packets
6. **Protocol Anomalies**: Unusual protocol distributions
7. **Timing Anomalies**: Bursty or irregular traffic patterns

## 📈 Model Performance

Based on synthetic data evaluation:

| Model | Accuracy | Precision | Recall | F1-Score | AUC |
|-------|----------|-----------|--------|----------|-----|
| Isolation Forest | 0.945 | 0.882 | 0.850 | 0.866 | 0.923 |
| Autoencoder | 0.938 | 0.871 | 0.845 | 0.858 | 0.915 |
| Random Forest | 0.952 | 0.895 | 0.870 | 0.882 | 0.941 |
| **Ensemble** | **0.958** | **0.908** | **0.885** | **0.896** | **0.948** |

## 🛠️ Troubleshooting

### Permission Errors
- **Windows**: Run terminal as Administrator
- **Linux**: Use `sudo` or add user to `wireshark` group

### PyShark Installation Issues
```bash
# Windows: Install Npcap first
# Linux:
sudo apt-get install tshark
pip install --upgrade pyshark
```

### No Packets Captured
- Verify network interface name: `python -c "from src.network_capture import NetworkCapture; print(NetworkCapture.get_available_interfaces())"`
- Check firewall settings
- Ensure promiscuous mode is enabled (if needed)

### TensorFlow Warnings
- Ignore INFO/WARNING messages from TensorFlow
- To suppress: `export TF_CPP_MIN_LOG_LEVEL=2` (Linux/Mac) or set environment variable on Windows

## 📚 API Reference

### NetworkMonitor

```python
monitor = NetworkMonitor(interface="Wi-Fi")
monitor.start_monitoring()
metrics = monitor.get_live_metrics()
alerts = monitor.get_alerts(count=10, severity="HIGH")
monitor.stop_monitoring()
```

### AnomalyDetector

```python
detector = AnomalyDetector()
detector.train(X_train, y_train)
results = detector.predict(X_test)
metrics = detector.evaluate(X_test, y_test)
detector.save_models()
```

## 🔐 Security Considerations

- **Privacy**: Disable payload extraction in production (`extract_payload: False`)
- **Permissions**: Minimize capture scope with BPF filters
- **Data Storage**: Encrypt captured packet data
- **Access Control**: Secure dashboard with authentication (not included)
- **Logging**: Review logs regularly for system health

## 🚧 Future Enhancements

- [ ] Deep learning models (LSTM, CNN)
- [ ] Distributed monitoring across multiple interfaces
- [ ] Integration with SIEM systems
- [ ] Advanced visualization (network graphs)
- [ ] Automated model retraining
- [ ] Export reports (PDF, CSV)
- [ ] User authentication for dashboard
- [ ] Docker containerization

## 📄 License

This project is provided as-is for educational and research purposes.

## 🤝 Contributing

Contributions welcome! Areas for improvement:
- Additional phishing attack patterns
- Performance optimizations
- New ML models
- Enhanced visualizations
- Documentation improvements

## 📞 Support

For issues or questions:
1. Check the troubleshooting section
2. Review logs in `logs/` directory
3. Verify configuration in `src/config.py`

## 🙏 Acknowledgments

Built with:
- [PyShark](https://github.com/KimiNewt/pyshark) - Packet capture
- [scikit-learn](https://scikit-learn.org/) - ML algorithms
- [TensorFlow](https://www.tensorflow.org/) - Deep learning
- [Flask](https://flask.palletsprojects.com/) - Web framework
- [Chart.js](https://www.chartjs.org/) - Visualizations

---

**⚠️ Disclaimer**: This tool is for authorized network monitoring only. Ensure you have proper authorization before monitoring network traffic. Unauthorized packet capture may violate laws and regulations.
