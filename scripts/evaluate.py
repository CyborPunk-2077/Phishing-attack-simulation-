"""
Model Evaluation Script
Evaluate trained models and generate detailed reports
"""

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    classification_report, 
    confusion_matrix, 
    roc_curve, 
    auc,
    precision_recall_curve
)
import sys
from pathlib import Path
import json

# Add parent directory to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from anomaly_detector import AnomalyDetector
from config import DATA_PATHS, REPORTS_DIR

# Set style
sns.set_style("darkgrid")
plt.rcParams['figure.figsize'] = (12, 8)


def load_test_data():
    """Load test data"""
    if not DATA_PATHS["test_data"].exists():
        raise FileNotFoundError("Test data not found. Run train_models.py first.")
    
    df = pd.read_csv(DATA_PATHS["test_data"])
    X_test = df.drop('label', axis=1)
    y_test = df['label'].values
    
    return X_test, y_test


def plot_confusion_matrices(metrics, save_path):
    """Plot confusion matrices for all models"""
    fig, axes = plt.subplots(2, 2, figsize=(14, 12))
    fig.suptitle('Confusion Matrices - All Models', fontsize=16, fontweight='bold')
    
    models = ['isolation_forest', 'autoencoder', 'random_forest', 'ensemble']
    
    for idx, (ax, model_name) in enumerate(zip(axes.flat, models)):
        if model_name in metrics:
            cm = np.array(metrics[model_name]['confusion_matrix'])
            
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax,
                       xticklabels=['Normal', 'Anomaly'],
                       yticklabels=['Normal', 'Anomaly'])
            
            ax.set_title(f'{model_name.replace("_", " ").title()}', fontweight='bold')
            ax.set_ylabel('True Label')
            ax.set_xlabel('Predicted Label')
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"Saved confusion matrices to {save_path}")


def plot_roc_curves(detector, X_test, y_test, save_path):
    """Plot ROC curves for all models"""
    results = detector.predict(X_test)
    
    plt.figure(figsize=(10, 8))
    
    models = {
        'Isolation Forest': results['isolation_forest_scores'],
        'Autoencoder': results['autoencoder_scores'],
        'Random Forest': results['random_forest_scores'],
        'Ensemble': results['ensemble_scores']
    }
    
    for model_name, scores in models.items():
        if scores is not None:
            # For isolation forest, invert scores (lower is more anomalous)
            if model_name == 'Isolation Forest':
                scores = -scores
            
            fpr, tpr, _ = roc_curve(y_test, scores)
            roc_auc = auc(fpr, tpr)
            
            plt.plot(fpr, tpr, linewidth=2, 
                    label=f'{model_name} (AUC = {roc_auc:.3f})')
    
    plt.plot([0, 1], [0, 1], 'k--', linewidth=1, label='Random Classifier')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate', fontsize=12)
    plt.ylabel('True Positive Rate', fontsize=12)
    plt.title('ROC Curves - Model Comparison', fontsize=14, fontweight='bold')
    plt.legend(loc='lower right', fontsize=10)
    plt.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"Saved ROC curves to {save_path}")


def plot_precision_recall_curves(detector, X_test, y_test, save_path):
    """Plot Precision-Recall curves"""
    results = detector.predict(X_test)
    
    plt.figure(figsize=(10, 8))
    
    models = {
        'Isolation Forest': results['isolation_forest_scores'],
        'Autoencoder': results['autoencoder_scores'],
        'Random Forest': results['random_forest_scores'],
        'Ensemble': results['ensemble_scores']
    }
    
    for model_name, scores in models.items():
        if scores is not None:
            if model_name == 'Isolation Forest':
                scores = -scores
            
            precision, recall, _ = precision_recall_curve(y_test, scores)
            
            plt.plot(recall, precision, linewidth=2, label=model_name)
    
    plt.xlabel('Recall', fontsize=12)
    plt.ylabel('Precision', fontsize=12)
    plt.title('Precision-Recall Curves - Model Comparison', fontsize=14, fontweight='bold')
    plt.legend(loc='best', fontsize=10)
    plt.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"Saved Precision-Recall curves to {save_path}")


def generate_report(metrics):
    """Generate text report"""
    report_path = REPORTS_DIR / "evaluation_report.txt"
    
    with open(report_path, 'w') as f:
        f.write("=" * 80 + "\n")
        f.write("NETWORK ANOMALY DETECTION - MODEL EVALUATION REPORT\n")
        f.write("=" * 80 + "\n\n")
        
        for model_name, model_metrics in metrics.items():
            f.write(f"\n{model_name.upper().replace('_', ' ')}\n")
            f.write("-" * 80 + "\n")
            f.write(f"Accuracy:  {model_metrics['accuracy']:.4f}\n")
            f.write(f"Precision: {model_metrics['precision']:.4f}\n")
            f.write(f"Recall:    {model_metrics['recall']:.4f}\n")
            f.write(f"F1-Score:  {model_metrics['f1_score']:.4f}\n")
            if model_metrics['auc'] is not None:
                f.write(f"AUC:       {model_metrics['auc']:.4f}\n")
            
            f.write("\nConfusion Matrix:\n")
            cm = np.array(model_metrics['confusion_matrix'])
            f.write(f"                Predicted\n")
            f.write(f"              Normal  Anomaly\n")
            f.write(f"Actual Normal   {cm[0][0]:5d}   {cm[0][1]:5d}\n")
            f.write(f"       Anomaly  {cm[1][0]:5d}   {cm[1][1]:5d}\n")
            f.write("\n")
        
        f.write("=" * 80 + "\n")
    
    print(f"Saved evaluation report to {report_path}")


def main():
    """Main evaluation function"""
    print("=" * 80)
    print("MODEL EVALUATION")
    print("=" * 80)
    
    # Load test data
    print("\nLoading test data...")
    X_test, y_test = load_test_data()
    print(f"Test set size: {len(X_test)} samples")
    print(f"Normal: {sum(y_test == 0)}, Anomaly: {sum(y_test == 1)}")
    
    # Load trained models
    print("\nLoading trained models...")
    detector = AnomalyDetector()
    detector.load_models()
    
    # Evaluate
    print("\nEvaluating models...")
    metrics = detector.evaluate(X_test, y_test)
    
    # Print results
    print("\n" + "=" * 80)
    print("EVALUATION RESULTS")
    print("=" * 80)
    
    for model_name, model_metrics in metrics.items():
        print(f"\n{model_name.upper().replace('_', ' ')}:")
        print(f"  Accuracy:  {model_metrics['accuracy']:.4f}")
        print(f"  Precision: {model_metrics['precision']:.4f}")
        print(f"  Recall:    {model_metrics['recall']:.4f}")
        print(f"  F1-Score:  {model_metrics['f1_score']:.4f}")
        if model_metrics['auc'] is not None:
            print(f"  AUC:       {model_metrics['auc']:.4f}")
    
    # Generate visualizations
    print("\n" + "=" * 80)
    print("GENERATING VISUALIZATIONS")
    print("=" * 80)
    
    plot_confusion_matrices(metrics, REPORTS_DIR / "confusion_matrices.png")
    plot_roc_curves(detector, X_test, y_test, REPORTS_DIR / "roc_curves.png")
    plot_precision_recall_curves(detector, X_test, y_test, REPORTS_DIR / "precision_recall_curves.png")
    
    # Generate text report
    generate_report(metrics)
    
    print("\n" + "=" * 80)
    print("EVALUATION COMPLETED")
    print("=" * 80)
    print(f"\nReports saved to: {REPORTS_DIR}")


if __name__ == "__main__":
    main()
