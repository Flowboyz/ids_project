"""
Model Evaluation & Performance Diagnostics Pipeline.

Role & Purpose:
    Evaluates the trained PCA-Conv1D-LSTM model against held-out benchmark test data
    and generates empirical diagnostic artifacts for academic and audit verification:
    1. Quantitative Metrics:
       - Accuracy: Total proportion of correctly classified flows.
       - Precision: Ratio of true cyber threats among all flagged alerts (minimizing false alarms).
       - Recall (Sensitivity): Ratio of detected cyber threats among all actual attacks (vital for zero-day defense).
       - F1-Score: Harmonic mean of precision and recall.
    2. Confusion Matrix Heatmap:
       Plots a 2x2 matrix [TN, FP; FN, TP] visual representation saved to `models/confusion_matrix.png`.
    3. Training & Validation Learning Curves:
       Plots loss and accuracy convergence trajectories across training epochs saved to `models/training_curves.png`.
    4. Serialization:
       Persists `metrics.json` and `confusion_matrix.npy` for the Model Registry and SOC display.
"""

import os
import json
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
)
import matplotlib
matplotlib.use("Agg")  # Headless backend for server/CLI environments without X11/GUI display
import matplotlib.pyplot as plt

from tensorflow import keras


def evaluate(model: keras.Model, X_test_seq: np.ndarray, y_test: np.ndarray, models_dir: str = "models"):
    """
    Executes inference on the test sequence tensor and calculates key statistical metrics.
    
    Parameters:
        model (keras.Model): Trained Keras deep learning model.
        X_test_seq (np.ndarray): 3D test feature tensor of shape (N, 1, 22).
        y_test (np.ndarray): 1D ground truth binary array (0 = Benign, 1 = Malicious).
        models_dir (str): Directory where evaluation files will be exported.
        
    Returns:
        tuple[dict, np.ndarray]: (metrics_dictionary, confusion_matrix_2x2)
    """
    # Step 1: Perform model forward-pass inference to generate threat probabilities
    y_prob = model.predict(X_test_seq).ravel()
    
    # Step 2: Apply classification decision threshold (\tau = 0.5)
    y_pred = (y_prob >= 0.5).astype(int)

    # Step 3: Compute empirical classification metrics
    metrics = {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_test, y_pred, zero_division=0)),
    }

    # Step 4: Compute 2x2 Confusion Matrix:
    # [ True Negatives (TN)   False Positives (FP) ]
    # [ False Negatives (FN)  True Positives (TP)  ]
    cm = confusion_matrix(y_test, y_pred)

    # Step 5: Export metrics to JSON and matrix to raw numpy binary file
    with open(os.path.join(models_dir, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)
    np.save(os.path.join(models_dir, "confusion_matrix.npy"), cm)

    # Step 6: Render Confusion Matrix Heatmap visualization
    fig, ax = plt.subplots(figsize=(4.5, 4.5))
    im = ax.imshow(cm, cmap="Blues", interpolation="nearest")
    
    # Configure axes labels
    ax.set_xticks([0, 1])
    ax.set_xticklabels(["Normal (0)", "Attack (1)"], fontweight="bold")
    ax.set_yticks([0, 1])
    ax.set_yticklabels(["Normal (0)", "Attack (1)"], fontweight="bold")
    ax.set_xlabel("Predicted Label", fontweight="bold", fontsize=10)
    ax.set_ylabel("True Ground Truth Label", fontweight="bold", fontsize=10)
    
    # Annotate cell counts with contrast-adaptive color
    for i in range(2):
        for j in range(2):
            cell_val = cm[i, j]
            color = "white" if cell_val > cm.max() / 2 else "black"
            ax.text(j, i, f"{cell_val:,}", ha="center", va="center", color=color, fontweight="bold")
            
    ax.set_title("Confusion Matrix (UNSW-NB15)", fontsize=11, fontweight="bold")
    fig.tight_layout()
    
    # Save high-resolution PNG
    fig.savefig(os.path.join(models_dir, "confusion_matrix.png"), dpi=150)
    plt.close(fig)

    return metrics, cm


def plot_training_curves(models_dir: str = "models"):
    """
    Renders Loss and Accuracy convergence curves across all completed training epochs.
    
    Reads history dictionary saved in `history.pkl` and produces a side-by-side
    dual-axis plot comparing Training vs. Validation Loss and Training vs. Validation Accuracy.
    
    Parameters:
        models_dir (str): Directory containing history.pkl and where training_curves.png will be saved.
    """
    history_path = os.path.join(models_dir, "history.pkl")
    if not os.path.exists(history_path):
        print(f"[Warning] {history_path} does not exist. Skipping curve plotting.")
        return

    history = joblib.load(history_path)

    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
    
    # Subplot 1: Binary Cross-Entropy Loss
    axes[0].plot(history["loss"], label="Train Loss", color="#0284c7", linewidth=2)
    axes[0].plot(history["val_loss"], label="Val Loss", color="#ea580c", linestyle="--", linewidth=2)
    axes[0].set_title("Loss Convergence (Binary Crossentropy)", fontweight="bold")
    axes[0].set_xlabel("Epoch", fontweight="bold")
    axes[0].set_ylabel("Loss", fontweight="bold")
    axes[0].grid(True, linestyle=":", alpha=0.6)
    axes[0].legend()

    # Subplot 2: Classification Accuracy
    axes[1].plot(history["accuracy"], label="Train Accuracy", color="#16a34a", linewidth=2)
    axes[1].plot(history["val_accuracy"], label="Val Accuracy", color="#9333ea", linestyle="--", linewidth=2)
    axes[1].set_title("Classification Accuracy", fontweight="bold")
    axes[1].set_xlabel("Epoch", fontweight="bold")
    axes[1].set_ylabel("Accuracy", fontweight="bold")
    axes[1].grid(True, linestyle=":", alpha=0.6)
    axes[1].legend()

    fig.tight_layout()
    fig.savefig(os.path.join(models_dir, "training_curves.png"), dpi=150)
    plt.close(fig)
    print(f"[Plot] Training curves saved to {os.path.join(models_dir, 'training_curves.png')}.")


if __name__ == "__main__":
    import sys
    sys.path.append(os.path.dirname(__file__))
    from preprocess import load_data, split_features_label, CATEGORICAL_COLS
    from train import reshape_for_sequence

    models_dir = "models"
    model_path = os.path.join(models_dir, "model.keras")
    
    if os.path.exists(model_path):
        print("[Evaluate] Loading model and preprocessors for evaluation...")
        model = keras.models.load_model(model_path)

        train_path = "data/UNSW_NB15_training-set.csv"
        test_path = "data/UNSW_NB15_testing-set.csv"
        
        if os.path.exists(test_path):
            train_df, test_df = load_data(train_path, test_path)
            
            # Load production transformation artifacts
            encoder = joblib.load(os.path.join(models_dir, "encoder.pkl"))
            scaler = joblib.load(os.path.join(models_dir, "scaler.pkl"))
            pca = joblib.load(os.path.join(models_dir, "pca.pkl"))

            # Transform raw test partition using identical pipeline
            X_test_raw, y_test, _ = split_features_label(test_df)
            cat_cols = [c for c in CATEGORICAL_COLS if c in X_test_raw.columns]
            num_cols = [c for c in X_test_raw.columns if c not in cat_cols]

            test_cat_encoded = encoder.transform(X_test_raw[cat_cols])
            test_num_scaled = scaler.transform(X_test_raw[num_cols])
            X_test_processed = np.hstack([test_num_scaled, test_cat_encoded])
            X_test_pca = pca.transform(X_test_processed)
            X_test_seq = reshape_for_sequence(X_test_pca)

            # Execute evaluation and generate charts
            metrics, cm = evaluate(model, X_test_seq, y_test, models_dir)
            plot_training_curves(models_dir)

            print("[Evaluation Results Summary]")
            for k, v in metrics.items():
                print(f"  - {k.capitalize()}: {v:.4f}")
            print("\nConfusion Matrix:\n", cm)
        else:
            print("[Warning] Test dataset file not found in data/.")
    else:
        print("[Warning] model.keras not found in models/. Run train.py first.")

