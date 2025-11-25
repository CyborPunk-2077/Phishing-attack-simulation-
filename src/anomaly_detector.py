"""
Anomaly Detection Engine
Multi-model ensemble for detecting phishing attacks in network traffic
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
import joblib
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any
from loguru import logger
import json
from datetime import datetime

from config import (
    MODEL_CONFIG,
    THRESHOLD_CONFIG,
    MODEL_PATHS,
    LOGS_DIR
)


class AutoencoderModel:
    """Autoencoder for anomaly detection using reconstruction error"""
    
    def __init__(self, input_dim: int, encoding_dim: int = 8, hidden_layers: List[int] = None):
        """
        Initialize autoencoder
        
        Args:
            input_dim: Number of input features
            encoding_dim: Dimension of encoded representation
            hidden_layers: List of hidden layer sizes
        """
        self.input_dim = input_dim
        self.encoding_dim = encoding_dim
        self.hidden_layers = hidden_layers or MODEL_CONFIG["autoencoder"]["hidden_layers"]
        self.model = None
        self.threshold = None
        
    def build_model(self):
        """Build autoencoder architecture"""
        # Encoder
        encoder_input = layers.Input(shape=(self.input_dim,))
        x = encoder_input
        
        for units in self.hidden_layers:
            x = layers.Dense(units, activation='relu')(x)
            x = layers.BatchNormalization()(x)
            x = layers.Dropout(0.2)(x)
        
        encoded = layers.Dense(self.encoding_dim, activation='relu', name='encoding')(x)
        
        # Decoder
        x = encoded
        for units in reversed(self.hidden_layers):
            x = layers.Dense(units, activation='relu')(x)
            x = layers.BatchNormalization()(x)
            x = layers.Dropout(0.2)(x)
        
        decoded = layers.Dense(self.input_dim, activation='linear')(x)
        
        # Autoencoder model
        self.model = keras.Model(encoder_input, decoded, name='autoencoder')
        
        # Compile
        self.model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=MODEL_CONFIG["autoencoder"]["learning_rate"]),
            loss='mse',
            metrics=['mae']
        )
        
        return self.model
    
    def train(self, X_train: np.ndarray, X_val: Optional[np.ndarray] = None, epochs: int = None):
        """
        Train autoencoder on normal traffic
        
        Args:
            X_train: Training data (normal traffic only)
            X_val: Validation data
            epochs: Number of training epochs
        """
        if self.model is None:
            self.build_model()
        
        epochs = epochs or MODEL_CONFIG["autoencoder"]["epochs"]
        batch_size = MODEL_CONFIG["autoencoder"]["batch_size"]
        
        callbacks = [
            keras.callbacks.EarlyStopping(
                monitor='val_loss' if X_val is not None else 'loss',
                patience=10,
                restore_best_weights=True
            ),
            keras.callbacks.ReduceLROnPlateau(
                monitor='val_loss' if X_val is not None else 'loss',
                factor=0.5,
                patience=5
            )
        ]
        
        history = self.model.fit(
            X_train, X_train,
            epochs=epochs,
            batch_size=batch_size,
            validation_data=(X_val, X_val) if X_val is not None else None,
            callbacks=callbacks,
            verbose=1
        )
        
        # Calculate threshold based on training data
        train_predictions = self.model.predict(X_train)
        train_errors = np.mean(np.square(X_train - train_predictions), axis=1)
        self.threshold = np.percentile(train_errors, 95)  # 95th percentile
        
        logger.info(f"Autoencoder trained. Threshold: {self.threshold:.4f}")
        
        return history
    
    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict anomalies
        
        Args:
            X: Input data
            
        Returns:
            Tuple of (anomaly_scores, predictions)
        """
        reconstructed = self.model.predict(X)
        reconstruction_errors = np.mean(np.square(X - reconstructed), axis=1)
        
        predictions = (reconstruction_errors > self.threshold).astype(int)
        
        return reconstruction_errors, predictions
    
    def save(self, filepath: Path):
        """Save model to file"""
        self.model.save(filepath)
        # Save threshold separately
        threshold_path = filepath.parent / f"{filepath.stem}_threshold.json"
        with open(threshold_path, 'w') as f:
            json.dump({"threshold": float(self.threshold)}, f)
        logger.info(f"Autoencoder saved to {filepath}")
    
    def load(self, filepath: Path):
        """Load model from file"""
        self.model = keras.models.load_model(filepath)
        # Load threshold
        threshold_path = filepath.parent / f"{filepath.stem}_threshold.json"
        if threshold_path.exists():
            with open(threshold_path, 'r') as f:
                self.threshold = json.load(f)["threshold"]
        logger.info(f"Autoencoder loaded from {filepath}")


class AnomalyDetector:
    """Ensemble anomaly detection system"""
    
    def __init__(self):
        """Initialize anomaly detector with multiple models"""
        self.isolation_forest = None
        self.autoencoder = None
        self.random_forest = None
        self.scaler = StandardScaler()
        self.feature_names = None
        self.is_trained = False
        
        # Setup logging
        logger.add(
            LOGS_DIR / "anomaly_detection.log",
            rotation="100 MB",
            retention="30 days",
            level="INFO"
        )
        
    def train(self, X_train: pd.DataFrame, y_train: Optional[np.ndarray] = None):
        """
        Train all anomaly detection models
        
        Args:
            X_train: Training features
            y_train: Training labels (optional, for supervised models)
        """
        logger.info("Starting model training...")
        
        self.feature_names = X_train.columns.tolist()
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        
        # Train Isolation Forest (unsupervised)
        logger.info("Training Isolation Forest...")
        self.isolation_forest = IsolationForest(
            **MODEL_CONFIG["isolation_forest"]
        )
        self.isolation_forest.fit(X_train_scaled)
        
        # Train Autoencoder (unsupervised)
        logger.info("Training Autoencoder...")
        self.autoencoder = AutoencoderModel(
            input_dim=X_train_scaled.shape[1],
            encoding_dim=MODEL_CONFIG["autoencoder"]["encoding_dim"],
            hidden_layers=MODEL_CONFIG["autoencoder"]["hidden_layers"]
        )
        
        # Split for validation
        val_split = MODEL_CONFIG["autoencoder"]["validation_split"]
        split_idx = int(len(X_train_scaled) * (1 - val_split))
        X_train_ae = X_train_scaled[:split_idx]
        X_val_ae = X_train_scaled[split_idx:]
        
        self.autoencoder.train(X_train_ae, X_val_ae)
        
        # Train Random Forest (supervised, if labels provided)
        if y_train is not None:
            logger.info("Training Random Forest...")
            self.random_forest = RandomForestClassifier(
                **MODEL_CONFIG["random_forest"]
            )
            self.random_forest.fit(X_train_scaled, y_train)
        
        self.is_trained = True
        logger.info("Model training completed")
        
    def predict(self, X: pd.DataFrame) -> Dict[str, Any]:
        """
        Predict anomalies using ensemble of models
        
        Args:
            X: Input features
            
        Returns:
            Dictionary with predictions and scores
        """
        if not self.is_trained:
            raise ValueError("Models not trained. Call train() first.")
        
        # Scale features
        X_scaled = self.scaler.transform(X)
        
        results = {
            "isolation_forest_scores": None,
            "isolation_forest_predictions": None,
            "autoencoder_scores": None,
            "autoencoder_predictions": None,
            "random_forest_scores": None,
            "random_forest_predictions": None,
            "ensemble_scores": None,
            "ensemble_predictions": None
        }
        
        # Isolation Forest predictions
        if_scores = self.isolation_forest.score_samples(X_scaled)
        if_predictions = self.isolation_forest.predict(X_scaled)
        if_predictions = (if_predictions == -1).astype(int)  # Convert to 0/1
        
        results["isolation_forest_scores"] = if_scores
        results["isolation_forest_predictions"] = if_predictions
        
        # Autoencoder predictions
        ae_scores, ae_predictions = self.autoencoder.predict(X_scaled)
        results["autoencoder_scores"] = ae_scores
        results["autoencoder_predictions"] = ae_predictions
        
        # Random Forest predictions (if available)
        if self.random_forest is not None:
            rf_predictions = self.random_forest.predict(X_scaled)
            rf_scores = self.random_forest.predict_proba(X_scaled)[:, 1]
            results["random_forest_scores"] = rf_scores
            results["random_forest_predictions"] = rf_predictions
        
        # Ensemble prediction (weighted voting)
        ensemble_scores = self._calculate_ensemble_score(results)
        ensemble_predictions = (ensemble_scores > THRESHOLD_CONFIG["ensemble_threshold"]).astype(int)
        
        results["ensemble_scores"] = ensemble_scores
        results["ensemble_predictions"] = ensemble_predictions
        
        return results
    
    def _calculate_ensemble_score(self, results: Dict[str, Any]) -> np.ndarray:
        """
        Calculate ensemble anomaly score
        
        Args:
            results: Dictionary with individual model results
            
        Returns:
            Array of ensemble scores
        """
        scores = []
        weights = []
        
        # Isolation Forest (normalize scores to 0-1)
        if_scores = results["isolation_forest_scores"]
        if_scores_norm = 1 / (1 + np.exp(if_scores))  # Sigmoid normalization
        scores.append(if_scores_norm)
        weights.append(0.3)
        
        # Autoencoder (normalize reconstruction errors)
        ae_scores = results["autoencoder_scores"]
        ae_scores_norm = np.clip(ae_scores / (self.autoencoder.threshold * 2), 0, 1)
        scores.append(ae_scores_norm)
        weights.append(0.4)
        
        # Random Forest (if available)
        if results["random_forest_scores"] is not None:
            rf_scores = results["random_forest_scores"]
            scores.append(rf_scores)
            weights.append(0.3)
        else:
            # Adjust weights if RF not available
            weights = [0.4, 0.6]
        
        # Weighted average
        ensemble_scores = np.average(scores, axis=0, weights=weights)
        
        return ensemble_scores
    
    def evaluate(self, X_test: pd.DataFrame, y_test: np.ndarray) -> Dict[str, Any]:
        """
        Evaluate model performance
        
        Args:
            X_test: Test features
            y_test: Test labels
            
        Returns:
            Dictionary with evaluation metrics
        """
        results = self.predict(X_test)
        
        metrics = {}
        
        # Evaluate each model
        for model_name in ["isolation_forest", "autoencoder", "random_forest", "ensemble"]:
            predictions = results[f"{model_name}_predictions"]
            
            if predictions is not None:
                report = classification_report(y_test, predictions, output_dict=True)
                cm = confusion_matrix(y_test, predictions)
                
                scores = results[f"{model_name}_scores"]
                if scores is not None:
                    try:
                        auc = roc_auc_score(y_test, scores)
                    except:
                        auc = None
                else:
                    auc = None
                
                metrics[model_name] = {
                    "classification_report": report,
                    "confusion_matrix": cm.tolist(),
                    "accuracy": report["accuracy"],
                    "precision": report["1"]["precision"],
                    "recall": report["1"]["recall"],
                    "f1_score": report["1"]["f1-score"],
                    "auc": auc
                }
        
        return metrics
    
    def save_models(self):
        """Save all trained models"""
        if not self.is_trained:
            logger.warning("No trained models to save")
            return
        
        # Save Isolation Forest
        joblib.dump(self.isolation_forest, MODEL_PATHS["isolation_forest"])
        logger.info(f"Isolation Forest saved to {MODEL_PATHS['isolation_forest']}")
        
        # Save Autoencoder
        self.autoencoder.save(MODEL_PATHS["autoencoder"])
        
        # Save Random Forest
        if self.random_forest is not None:
            joblib.dump(self.random_forest, MODEL_PATHS["random_forest"])
            logger.info(f"Random Forest saved to {MODEL_PATHS['random_forest']}")
        
        # Save scaler
        joblib.dump(self.scaler, MODEL_PATHS["scaler"])
        logger.info(f"Scaler saved to {MODEL_PATHS['scaler']}")
        
    def load_models(self):
        """Load trained models"""
        try:
            # Load Isolation Forest
            self.isolation_forest = joblib.load(MODEL_PATHS["isolation_forest"])
            
            # Load Autoencoder
            self.autoencoder = AutoencoderModel(input_dim=1, encoding_dim=1)  # Dummy init
            self.autoencoder.load(MODEL_PATHS["autoencoder"])
            
            # Load Random Forest
            if MODEL_PATHS["random_forest"].exists():
                self.random_forest = joblib.load(MODEL_PATHS["random_forest"])
            
            # Load scaler
            self.scaler = joblib.load(MODEL_PATHS["scaler"])
            
            self.is_trained = True
            logger.info("Models loaded successfully")
            
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            raise
