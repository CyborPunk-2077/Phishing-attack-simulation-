# Real Attack Testing Guide

## 🎯 Testing Real Network Attacks

This guide shows you how to test the anomaly detection system with **real network attacks** instead of simulated data.

## ⚠️ IMPORTANT WARNINGS

- **Only use in isolated test environments**
- **Do NOT run against production systems**
- **Ensure you have permission to test**
- **Some attacks may trigger security software**
- **Run as Administrator for packet capture**

## 🚀 Quick Start

### Step 1: Start the Dashboard (As Administrator)

```bash
# Run PowerShell/CMD as Administrator
cd C:\Users\Administrator\Downloads\prj1
python src\dashboard.py
```

Open browser: http://127.0.0.1:5000  
Click **"Start Monitoring"**

### Step 2: Launch Real Attacks

In a **new terminal** (also as Administrator):

```bash
cd C:\Users\Administrator\Downloads\prj1
python test_real_attacks.py
```

The script will:
1. Ask for target IP (default: 127.0.0.1 - localhost)
2. Confirm you want to proceed
3. Launch 5 different attack types
4. Generate real network traffic

### Step 3: Watch Detection

Monitor the dashboard to see:
- **Packets increasing** in real-time
- **Anomalies detected** as attacks occur
- **Alerts generated** with severity levels
- **Charts updating** with traffic patterns

## 🔧 Individual Attack Tests

You can also run individual attacks:

### Port Scan Attack

```python
from test_real_attacks import AttackSimulator

simulator = AttackSimulator(target_ip='127.0.0.1')
simulator.port_scan_attack(start_port=20, end_port=100)
```

**What it does**: Scans 81 ports (20-100) with TCP SYN packets  
**Detection**: System should flag high unique port count

### DNS Flood Attack

```python
simulator.dns_flood_attack(count=50)
```

**What it does**: Sends 50 DNS queries with random domains  
**Detection**: System should detect high DNS query rate

### SYN Flood Attack

```python
simulator.syn_flood_attack(target_port=80, count=100)
```

**What it does**: Sends 100 SYN packets without completing handshake  
**Detection**: System should flag high SYN ratio

### Suspicious Port Traffic

```python
simulator.suspicious_port_traffic(ports=[4444, 5555, 31337])
```

**What it does**: Attempts connections to known backdoor ports  
**Detection**: System should alert on suspicious port usage

### HTTP Flood

```python
simulator.http_flood_attack(count=50)
```

**What it does**: Sends 50 rapid HTTP requests  
**Detection**: System should detect unusual request rate

## 📊 Expected Results

After running the attack suite, you should see:

### Dashboard Metrics
- **Total Packets**: 300-500+ packets
- **Anomalies Detected**: 50-80% of traffic
- **Active Alerts**: 5-15 alerts

### Alert Types
- 🔴 **CRITICAL**: Port Scanning (80+ unique ports)
- 🟠 **HIGH**: DNS Tunneling/Flood
- 🟡 **MEDIUM**: Suspicious Port Usage
- 🟡 **MEDIUM**: SYN Flood Pattern

### Charts
- **Packet Rate**: Spikes during attacks
- **Anomaly Rate**: Peaks at 70-90% during attacks

## 🎯 Advanced Testing

### Test Against Remote Target

```bash
python test_real_attacks.py
# When prompted, enter: 192.168.1.100
```

**Note**: Only test against systems you own or have permission to test!

### Custom Attack Parameters

Edit `test_real_attacks.py` to customize:

```python
# More aggressive port scan
simulator.port_scan_attack(start_port=1, end_port=1000, delay=0.001)

# Larger DNS flood
simulator.dns_flood_attack(count=200, delay=0.005)

# Different suspicious ports
simulator.suspicious_port_traffic(ports=[6666, 7777, 8888])
```

### Continuous Attack Mode

```python
# In test_real_attacks.py, add loop:
while True:
    simulator.port_scan_attack(start_port=20, end_port=100)
    time.sleep(10)
    simulator.dns_flood_attack(count=30)
    time.sleep(10)
```

## 🔍 Verification Steps

### 1. Check Dashboard Alerts

Look for alerts with details like:
```
🚨 [CRITICAL] - ml_detection
   Source: 127.0.0.1
   Detected Patterns: Port Scanning
   Unique Dst Ports: 81
   Anomaly Score: 0.92
```

### 2. Review Saved Anomalies

Check `data/anomalies/` folder for saved packet captures:
```
anomaly_20251125_001234_0.923.json
```

### 3. Check Logs

Review `logs/network_monitor.log`:
```
2025-11-25 00:12:34 | WARNING | ALERT: HIGH - ml_detection - 127.0.0.1 -> 127.0.0.1:80
```

### 4. Verify Model Detection

Run evaluation:
```bash
python scripts\evaluate.py
```

## 🛠️ Troubleshooting

### No Packets Captured

**Problem**: Dashboard shows 0 packets  
**Solution**: Run dashboard as Administrator

```bash
# Right-click PowerShell → "Run as administrator"
cd C:\Users\Administrator\Downloads\prj1
python src\dashboard.py
```

### Attacks Not Detected

**Problem**: Attacks run but no anomalies detected  
**Solutions**:
1. Ensure models are trained: `python scripts\train_models.py`
2. Lower detection threshold in `src/config.py`:
   ```python
   THRESHOLD_CONFIG = {
       "ensemble_threshold": 0.5,  # Lower = more sensitive
   }
   ```

### Permission Errors

**Problem**: "Permission denied" errors  
**Solution**: Run both dashboard AND attack script as Administrator

### Firewall Blocks

**Problem**: Windows Firewall blocks attacks  
**Solution**: Temporarily disable firewall or add exception (testing only!)

## 📈 Performance Tuning

### Increase Detection Sensitivity

Edit `src/config.py`:

```python
THRESHOLD_CONFIG = {
    "isolation_forest_threshold": -0.3,  # Lower = more sensitive
    "ensemble_threshold": 0.5,           # Lower = more alerts
    "alert_threshold": 0.7,              # Lower = more alerts
}
```

### Faster Processing

```python
MONITORING_CONFIG = {
    "processing_interval": 2,  # Process every 2 seconds (faster)
    "buffer_size": 5000,       # Smaller buffer
}
```

## 🎓 Learning Exercises

### Exercise 1: Tune Detection Thresholds
1. Run attacks with default settings
2. Note false positive/negative rate
3. Adjust thresholds
4. Re-run and compare

### Exercise 2: Create Custom Attack
1. Write new attack function in `test_real_attacks.py`
2. Run against system
3. Verify detection
4. Analyze which features triggered alert

### Exercise 3: Bypass Detection
1. Try to craft traffic that evades detection
2. Use slower scan rates, randomized timing
3. See if you can fool the system
4. Improve detection based on findings

## 📚 Additional Resources

- **Nmap**: Professional port scanning tool
- **hping3**: Advanced packet crafting
- **Wireshark**: Capture and analyze traffic
- **Scapy**: Python packet manipulation

## ✅ Success Criteria

Your system is working correctly if:

✓ Dashboard captures packets when monitoring  
✓ Port scans trigger CRITICAL alerts  
✓ DNS floods detected as HIGH severity  
✓ Suspicious ports flagged  
✓ Anomaly rate spikes during attacks  
✓ Charts show traffic patterns  
✓ Alerts contain detailed forensics  

---

**Remember**: Always test responsibly and only on systems you own or have explicit permission to test!
