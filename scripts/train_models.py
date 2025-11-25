"""
Model Training Pipeline
Train anomaly detection models on network traffic data
"""

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from pathlib import Path
import sys
from loguru import logger
import json

# Add parent directory to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from anomaly_detector import AnomalyDetector
from feature_extractor import NetworkFeatureExtractor
from config import (
    TRAINING_CONFIG,
    DATA_PATHS,
    MODELS_DIR,
    REPORTS_DIR
)


def generate_training_data(n_normal: int = 5000, n_anomaly: int = 500) -> pd.DataFrame:
    """
    Generate synthetic training data for demonstration
    In production, replace with real network traffic data
    
    Args:
        n_normal: Number of normal traffic samples
        n_anomaly: Number of anomalous samples
        
    Returns:
        DataFrame with features and labels
    """
    logger.info(f"Generating synthetic training data: {n_normal} normal, {n_anomaly} anomaly")
    
    np.random.seed(TRAINING_CONFIG["random_state"])
    
    # Normal traffic patterns
    normal_data = {
        'size_mean': np.random.normal(500, 100, n_normal),
        'size_std': np.random.normal(100, 20, n_normal),
        'size_min': np.random.normal(64, 10, n_normal),
        'size_max': np.random.normal(1500, 200, n_normal),
        'size_median': np.random.normal(450, 90, n_normal),
        'size_variance': np.random.normal(10000, 2000, n_normal),
        'iat_mean': np.random.normal(0.01, 0.005, n_normal),
        'iat_std': np.random.normal(0.005, 0.001, n_normal),
        'iat_min': np.random.normal(0.001, 0.0005, n_normal),
        'iat_max': np.random.normal(0.05, 0.01, n_normal),
        'tcp_ratio': np.random.beta(8, 2, n_normal),
        'udp_ratio': np.random.beta(2, 8, n_normal),
        'icmp_ratio': np.random.beta(1, 20, n_normal),
        'other_ratio': np.random.beta(1, 50, n_normal),
        'unique_src_ports': np.random.poisson(5, n_normal),
        'unique_dst_ports': np.random.poisson(3, n_normal),
        'port_scan_indicator': np.zeros(n_normal),
        'suspicious_port_count': np.zeros(n_normal),
        'total_packets': np.random.poisson(100, n_normal),
        'packet_rate': np.random.normal(10, 2, n_normal),
        'payload_mean': np.random.normal(400, 80, n_normal),
        'payload_std': np.random.normal(80, 15, n_normal),
        'payload_ratio': np.random.beta(7, 3, n_normal),
        'dns_query_rate': np.random.exponential(0.5, n_normal),
        'dns_ratio': np.random.beta(1, 10, n_normal),
        'size_entropy': np.random.normal(3.0, 0.5, n_normal),
        'port_entropy': np.random.normal(2.0, 0.3, n_normal),
        'burst_score': np.random.exponential(1.0, n_normal),
        'syn_ratio': np.random.beta(2, 8, n_normal),
        'fin_ratio': np.random.beta(2, 8, n_normal),
        'rst_ratio': np.random.beta(1, 20, n_normal),
        'psh_ratio': np.random.beta(3, 7, n_normal),
    }
    
    # Anomalous traffic patterns (phishing attacks)
    anomaly_data = {
        'size_mean': np.random.normal(300, 150, n_anomaly),  # Unusual sizes
        'size_std': np.random.normal(200, 50, n_anomaly),  # High variance
        'size_min': np.random.normal(50, 20, n_anomaly),
        'size_max': np.random.normal(2000, 500, n_anomaly),
        'size_median': np.random.normal(250, 100, n_anomaly),
        'size_variance': np.random.normal(40000, 10000, n_anomaly),
        'iat_mean': np.random.normal(0.001, 0.0005, n_anomaly),  # Very fast
        'iat_std': np.random.normal(0.01, 0.005, n_anomaly),
        'iat_min': np.random.normal(0.0001, 0.00005, n_anomaly),
        'iat_max': np.random.normal(0.1, 0.05, n_anomaly),
        'tcp_ratio': np.random.beta(5, 5, n_anomaly),  # Mixed protocols
        'udp_ratio': np.random.beta(5, 5, n_anomaly),
        'icmp_ratio': np.random.beta(2, 8, n_anomaly),
        'other_ratio': np.random.beta(2, 8, n_anomaly),
        'unique_src_ports': np.random.poisson(15, n_anomaly),  # More ports
        'unique_dst_ports': np.random.poisson(25, n_anomaly),  # Port scanning
        'port_scan_indicator': np.random.binomial(1, 0.7, n_anomaly),
        'suspicious_port_count': np.random.poisson(3, n_anomaly),  # Suspicious ports
        'total_packets': np.random.poisson(200, n_anomaly),  # More packets
        'packet_rate': np.random.normal(50, 20, n_anomaly),  # Higher rate
        'payload_mean': np.random.normal(200, 100, n_anomaly),
        'payload_std': np.random.normal(150, 50, n_anomaly),
        'payload_ratio': np.random.beta(3, 7, n_anomaly),
        'dns_query_rate': np.random.exponential(5, n_anomaly),  # DNS tunneling
        'dns_ratio': np.random.beta(5, 5, n_anomaly),
        'size_entropy': np.random.normal(4.5, 0.8, n_anomaly),  # High entropy
        'port_entropy': np.random.normal(3.5, 0.5, n_anomaly),
        'burst_score': np.random.exponential(5.0, n_anomaly),  # Bursty
        'syn_ratio': np.random.beta(8, 2, n_anomaly),  # SYN flood
        'fin_ratio': np.random.beta(1, 10, n_anomaly),
        'rst_ratio': np.random.beta(5, 5, n_anomaly),  # Connection resets
        'psh_ratio': np.random.beta(2, 8, n_anomaly),
    }
    
    # Create DataFrames
    df_normal = pd.DataFrame(normal_data)
    df_normal['label'] = 0
    
    df_anomaly = pd.DataFrame(anomaly_data)
    df_anomaly['label'] = 1
    
    # Combine and shuffle
    df = pd.concat([df_normal, df_anomaly], ignore_index=True)
    df = df.sample(frac=1, random_state=TRAINING_CONFIG["random_state"]).reset_index(drop=True)
    
    logger.info(f"Generated {len(df)} samples")
    
    return df


def train_models():
    """Train all anomaly detection models"""
    logger.info("=" * 80)
    logger.info("Starting Model Training Pipeline")
    logger.info("=" * 80)
    
    # Generate or load training data
    if DATA_PATHS["training_data"].exists():
        logger.info(f"Loading training data from {DATA_PATHS['training_data']}")
        df = pd.read_csv(DATA_PATHS["training_data"])
    else:
        logger.info("Generating synthetic training data...")
        df = generate_training_data(n_normal=5000, n_anomaly=500)
        df.to_csv(DATA_PATHS["training_data"], index=False)
        logger.info(f"Saved training data to {DATA_PATHS['training_data']}")
    
    # Separate features and labels
    X = df.drop('label', axis=1)
    y = df['label'].values
    
    logger.info(f"Dataset shape: {X.shape}")
    logger.info(f"Normal samples: {sum(y == 0)}, Anomaly samples: {sum(y == 1)}")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=1 - TRAINING_CONFIG["train_test_split"],
        random_state=TRAINING_CONFIG["random_state"],
        stratify=y
    )
    
    logger.info(f"Training set: {len(X_train)}, Test set: {len(X_test)}")
    
    # Save test data
    test_df = X_test.copy()
    test_df['label'] = y_test
    test_df.to_csv(DATA_PATHS["test_data"], index=False)
    logger.info(f"Saved test data to {DATA_PATHS['test_data']}")
    
    # Initialize detector
    detector = AnomalyDetector()
    
    # Train models
    logger.info("\n" + "=" * 80)
    logger.info("Training Models")
    logger.info("=" * 80)
    
    detector.train(X_train, y_train)
    
    # Evaluate models
    logger.info("\n" + "=" * 80)
    logger.info("Evaluating Models")
    logger.info("=" * 80)
    
    metrics = detector.evaluate(X_test, y_test)
    
    # Print results
    for model_name, model_metrics in metrics.items():
        logger.info(f"\n{model_name.upper()} Results:")
        logger.info(f"  Accuracy:  {model_metrics['accuracy']:.4f}")
        logger.info(f"  Precision: {model_metrics['precision']:.4f}")
        logger.info(f"  Recall:    {model_metrics['recall']:.4f}")
        logger.info(f"  F1-Score:  {model_metrics['f1_score']:.4f}")
        if model_metrics['auc'] is not None:
            logger.info(f"  AUC:       {model_metrics['auc']:.4f}")
    
    # Save metrics
    metrics_file = REPORTS_DIR / "training_metrics.json"
    with open(metrics_file, 'w') as f:
        # Convert numpy arrays to lists for JSON serialization
        metrics_serializable = {}
        for model_name, model_metrics in metrics.items():
            metrics_serializable[model_name] = {
                k: v.tolist() if isinstance(v, np.ndarray) else v
                for k, v in model_metrics.items()
            }
        json.dump(metrics_serializable, f, indent=2)
    logger.info(f"\nSaved metrics to {metrics_file}")
    
    # Save models
    if TRAINING_CONFIG["save_models"]:
        logger.info("\n" + "=" * 80)
        logger.info("Saving Models")
        logger.info("=" * 80)
        detector.save_models()
        logger.info("All models saved successfully")
    
    logger.info("\n" + "=" * 80)
    logger.info("Training Pipeline Completed Successfully")
    logger.info("=" * 80)
    
    return detector, metrics


if __name__ == "__main__":
    train_models()
