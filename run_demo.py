"""
Complete Demo Script
Demonstrates the entire network anomaly detection workflow
"""

import sys
import time
from pathlib import Path

# Add src to path
sys.path.append(str(Path(__file__).parent / "src"))

from loguru import logger
from scripts.train_models import train_models
from src.dashboard import app
from src.config import DASHBOARD_CONFIG
import threading
import webbrowser


def print_banner():
    """Print welcome banner"""
    print("\n" + "=" * 80)
    print("  NETWORK LAYER ANOMALY DETECTION FOR PHISHING ATTACKS")
    print("  Production-Ready ML System Demo")
    print("=" * 80 + "\n")


def print_section(title):
    """Print section header"""
    print("\n" + "-" * 80)
    print(f"  {title}")
    print("-" * 80 + "\n")


def run_demo():
    """Run complete demonstration"""
    print_banner()
    
    # Step 1: Train Models
    print_section("STEP 1: Training Anomaly Detection Models")
    print("This will train three ML models on synthetic network traffic data:")
    print("  - Isolation Forest (unsupervised outlier detection)")
    print("  - Autoencoder (deep learning reconstruction)")
    print("  - Random Forest (supervised classification)")
    print("\nStarting training...\n")
    
    try:
        detector, metrics = train_models()
        print("\n✓ Model training completed successfully!")
        
        # Print summary
        print("\nModel Performance Summary:")
        for model_name, model_metrics in metrics.items():
            print(f"\n{model_name.upper()}:")
            print(f"  Accuracy:  {model_metrics['accuracy']:.4f}")
            print(f"  Precision: {model_metrics['precision']:.4f}")
            print(f"  Recall:    {model_metrics['recall']:.4f}")
            print(f"  F1-Score:  {model_metrics['f1_score']:.4f}")
            
    except Exception as e:
        logger.error(f"Training failed: {e}")
        print(f"\n✗ Training failed: {e}")
        return
    
    # Step 2: Launch Dashboard
    print_section("STEP 2: Launching Interactive Dashboard")
    print("Starting web dashboard for real-time monitoring...")
    print(f"\nDashboard URL: http://{DASHBOARD_CONFIG['host']}:{DASHBOARD_CONFIG['port']}")
    print("\nThe dashboard provides:")
    print("  - Real-time network traffic monitoring")
    print("  - Live anomaly detection")
    print("  - Interactive charts and visualizations")
    print("  - Security alert management")
    
    # Open browser after short delay
    def open_browser():
        time.sleep(2)
        url = f"http://{DASHBOARD_CONFIG['host']}:{DASHBOARD_CONFIG['port']}"
        print(f"\n✓ Opening browser to {url}...")
        try:
            webbrowser.open(url)
        except:
            print("  (Could not auto-open browser, please open manually)")
    
    browser_thread = threading.Thread(target=open_browser, daemon=True)
    browser_thread.start()
    
    # Step 3: Instructions
    print_section("STEP 3: Using the Dashboard")
    print("Once the dashboard opens:")
    print("  1. Click 'Start Monitoring' to begin network capture")
    print("  2. Watch real-time metrics update")
    print("  3. View detected anomalies and alerts")
    print("  4. Click 'Stop Monitoring' when done")
    print("\nNOTE: You may need administrator/root privileges for packet capture")
    print("      On Windows: Run as Administrator")
    print("      On Linux: Use sudo or add user to wireshark group")
    
    print_section("Starting Dashboard Server")
    print("Press Ctrl+C to stop the server\n")
    
    try:
        # Run Flask app
        app.run(
            host=DASHBOARD_CONFIG['host'],
            port=DASHBOARD_CONFIG['port'],
            debug=False,  # Disable debug for cleaner output
            threaded=True
        )
    except KeyboardInterrupt:
        print("\n\n✓ Dashboard stopped by user")
    except Exception as e:
        logger.error(f"Dashboard error: {e}")
        print(f"\n✗ Dashboard error: {e}")
    
    print_section("Demo Completed")
    print("Thank you for trying the Network Anomaly Detection System!")
    print("\nNext Steps:")
    print("  - Review the README.md for detailed documentation")
    print("  - Customize configuration in src/config.py")
    print("  - Train on real network data for production use")
    print("  - Integrate with your security infrastructure")
    print("\n" + "=" * 80 + "\n")


if __name__ == "__main__":
    run_demo()
