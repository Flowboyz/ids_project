"""
Model Training Pipeline: PCA-Conv1D-LSTM Hybrid Deep Neural Classifier.

Role & Purpose:
    Implements dimensionality reduction and trains a state-of-the-art hybrid
    deep learning model for binary network intrusion detection (UNSW-NB15):
    1. Principal Component Analysis (PCA):
       Reduces high-dimensional feature vectors (190+ one-hot encoded variables)
       down to the minimal orthogonal basis retaining 95% cumulative variance (22 PCs).
    2. Tensor Reshaping:
       Formats static flow features into a 3D temporal sequence tensor:
       Shape: `(batch_size, timesteps=1, features=22)`.
    3. Hybrid Neural Network Architecture:
       - Conv1D Layers: Extracts local multi-feature spatial correlations and patterns.
       - LSTM Layers: Recurrent cell state memory gates capture sequential dependencies.
       - Dense Classification Head: Fully-connected sigmoid neuron produces probability score.
    4. Model Persistence:
       Saves `models/pca.pkl`, `models/model.keras`, and `models/history.pkl`.

Academic Citations & Design Rationale:
    Combining Convolutional Neural Networks (CNN) with Long Short-Term Memory (LSTM)
    allows the intrusion detection system to harness CNN's spatial feature abstraction
    alongside LSTM's sensitivity to temporal packet flow anomalies, yielding higher
    recall on evasive attack vectors.
"""

import os
import sys
import joblib
import numpy as np
from sklearn.decomposition import PCA

# Add parent directory to path to import preprocess module
sys.path.append(os.path.dirname(__file__))
from preprocess import load_data, preprocess

import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers


def fit_pca(X_train: np.ndarray, X_test: np.ndarray, models_dir: str = "models", variance_target: float = 0.95):
    """
    Fits Principal Component Analysis (PCA) on the training set to reduce dimensionality.
    
    Academic Rationale:
    High-dimensional one-hot representations can cause the "curse of dimensionality",
    slowing gradient descent and increasing variance. By targeting 95% explained variance,
    we eliminate collinearity and noise while compressing feature width dramatically.
    
    Parameters:
        X_train (np.ndarray): Scaled training feature matrix.
        X_test (np.ndarray):  Scaled testing feature matrix.
        models_dir (str):     Output folder for serialized pca.pkl.
        variance_target (float): Cumulative variance retention target (default: 0.95).
        
    Returns:
        tuple[np.ndarray, np.ndarray, PCA]: (X_train_pca, X_test_pca, fitted_pca_object)
    """
    # Initialize PCA with full Singular Value Decomposition (SVD)
    pca = PCA(n_components=variance_target, svd_solver="full")
    
    # Fit strictly on training partition only to prevent data leakage
    pca.fit(X_train)
    
    # Project both training and testing datasets onto the orthogonal eigenvector subspace
    X_train_pca = pca.transform(X_train)
    X_test_pca = pca.transform(X_test)
    
    # Persist the fitted projection matrix for live inference transformation
    joblib.dump(pca, os.path.join(models_dir, "pca.pkl"))
    
    print(f"[PCA] Reduced {X_train.shape[1]} input features -> {X_train_pca.shape[1]} principal components "
          f"({pca.explained_variance_ratio_.sum():.3f} cumulative variance retained).")
    
    return X_train_pca, X_test_pca, pca


def reshape_for_sequence(X: np.ndarray) -> np.ndarray:
    """
    Reshapes a 2D matrix into a 3D sequence tensor required by Conv1D and LSTM layers.
    
    Tensor Dimensions:
        Input:  (N_samples, N_features)
        Output: (N_samples, Timesteps=1, N_features)
        
    Parameters:
        X (np.ndarray): 2D array of samples and features.
        
    Returns:
        np.ndarray: 3D tensor ready for recurrent neural network consumption.
    """
    return X.reshape(X.shape[0], 1, X.shape[1])


def build_model(n_features: int) -> keras.Sequential:
    """
    Constructs the hybrid Conv1D + LSTM neural network topology.
    
    Architectural Specification:
    1. Input Layer: Accepts (timesteps=1, features=n_features).
    2. Conv1D Layer 1: 64 filters, kernel size 1, ReLU activation (extracts primitive feature interactions).
    3. Conv1D Layer 2: 128 filters, kernel size 1, ReLU activation (learns higher-order representations).
    4. LSTM Layer 1: 100 hidden recurrent units with return_sequences=True (passes sequential states).
    5. LSTM Layer 2: 50 hidden recurrent units (condenses recurrent memory state).
    6. Dense Layer: 50 units with ReLU activation.
    7. Dropout Layer: 30% dropout rate to mitigate co-adaptation and overfitting.
    8. Output Layer: Single sigmoid neuron emitting probability of intrusion in [0.0, 1.0].
    
    Parameters:
        n_features (int): Number of principal components (e.g., 22).
        
    Returns:
        keras.Sequential: Compiled Keras deep learning model.
    """
    model = keras.Sequential([
        layers.Input(shape=(1, n_features), name="network_packet_input"),
        
        # 1D Convolutional Feature Extraction Block
        layers.Conv1D(64, kernel_size=1, activation="relu", padding="same", name="conv1d_primary"),
        layers.Conv1D(128, kernel_size=1, activation="relu", padding="same", name="conv1d_secondary"),
        
        # Recurrent LSTM Memory Block
        layers.LSTM(100, return_sequences=True, name="lstm_stage_1"),
        layers.LSTM(50, return_sequences=False, name="lstm_stage_2"),
        
        # Fully-Connected Dense Classification Head
        layers.Dense(50, activation="relu", name="dense_representation"),
        layers.Dropout(0.3, name="dropout_regularization"),
        layers.Dense(1, activation="sigmoid", name="threat_probability_output"),
    ])
    
    # Compile with Adam optimizer (adaptive learning rate) and binary cross-entropy loss
    model.compile(
        optimizer="adam", 
        loss="binary_crossentropy", 
        metrics=["accuracy"]
    )
    return model


def main(train_path: str, test_path: str, models_dir: str = "models", epochs: int = 15, batch_size: int = 128):
    """
    End-to-end training pipeline orchestrator.
    
    Steps:
    1. Loads raw CSV datasets and applies one-hot encoding and Z-score normalization.
    2. Applies PCA dimensionality reduction.
    3. Reshapes arrays into 3D sequential tensors.
    4. Builds and compiles the Conv1D-LSTM architecture.
    5. Trains the model with early stopping on validation loss to prevent overfitting.
    6. Saves weights and training history.
    """
    os.makedirs(models_dir, exist_ok=True)

    # Step 1: Preprocess raw datasets
    print("[Pipeline] Executing feature engineering and normalization...")
    train_df, test_df = load_data(train_path, test_path)
    X_train, y_train, X_test, y_test, _ = preprocess(train_df, test_df, models_dir)

    # Step 2: Fit PCA dimensionality reduction
    X_train_pca, X_test_pca, pca = fit_pca(X_train, X_test, models_dir)

    # Step 3: Reshape for sequence tensor compatibility
    X_train_seq = reshape_for_sequence(X_train_pca)
    X_test_seq = reshape_for_sequence(X_test_pca)

    # Step 4: Construct deep neural model
    model = build_model(n_features=X_train_pca.shape[1])
    model.summary()

    # Step 5: Configure early stopping to halt training if validation loss ceases improving
    early_stop = keras.callbacks.EarlyStopping(
        monitor="val_loss", 
        patience=3, 
        restore_best_weights=True,
        verbose=1
    )

    # Step 6: Train neural network across epochs
    print(f"[Training] Commencing training across {epochs} epochs (batch size: {batch_size})...")
    history = model.fit(
        X_train_seq, y_train,
        validation_split=0.1,
        epochs=epochs,
        batch_size=batch_size,
        callbacks=[early_stop],
        verbose=2,
    )

    # Step 7: Persist trained model and convergence metrics
    model_path = os.path.join(models_dir, "model.keras")
    model.save(model_path)
    joblib.dump(history.history, os.path.join(models_dir, "history.pkl"))
    print(f"[Success] Model saved to {model_path}.")

    return model, history, X_test_seq, y_test


if __name__ == "__main__":
    train_csv = "data/UNSW_NB15_training-set.csv"
    test_csv = "data/UNSW_NB15_testing-set.csv"
    
    if os.path.exists(train_csv) and os.path.exists(test_csv):
        main(train_csv, test_csv)
    else:
        print("[Error] Training data missing. Run python scripts/download_data.py first.")

