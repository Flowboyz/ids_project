"""
Data Ingestion & Feature Preprocessing Pipeline (UNSW-NB15 Benchmark).

Role & Purpose:
    Loads raw CSV partitions of the UNSW-NB15 network intrusion dataset,
    separates input telemetry features from ground-truth labels, applies
    rigorous statistical normalization and categorical encoding, and persists
    fitted transformation artifacts for production inference.

Methodological Rigor & Data Leakage Prevention:
    In strict compliance with academic machine learning best practices:
    - The transformation objects (OneHotEncoder, StandardScaler) are fit
      EXCLUSIVELY on the training dataset partition (`X_train`).
    - The test dataset partition (`X_test`) is transformed using the previously
      fitted parameters without re-fitting.
    - This eliminates data snooping / target leakage, ensuring that test metrics
      accurately reflect model generalization on unseen network traffic.

Output Artifacts:
    - models/encoder.pkl: Fitted OneHotEncoder for categorical protocol fields.
    - models/scaler.pkl:  Fitted StandardScaler for numeric flow measurements.
"""

import os
import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, OneHotEncoder

# Categorical network attributes requiring one-hot binary encoding
CATEGORICAL_COLS = ["proto", "service", "state"]

# Columns excluded from feature matrix (identifier IDs and target multiclass categories)
DROP_COLS = ["id", "attack_cat"]

# Ground-truth binary classification target: 0 = Benign/Normal, 1 = Malicious/Attack
LABEL_COL = "label"


def load_data(train_path: str, test_path: str):
    """
    Loads training and test CSV files into pandas DataFrames.
    
    Parameters:
        train_path (str): File system path to UNSW_NB15_training-set.csv.
        test_path (str):  File system path to UNSW_NB15_testing-set.csv.
        
    Returns:
        tuple[pd.DataFrame, pd.DataFrame]: (train_df, test_df) loaded raw data.
    """
    train_df = pd.read_csv(train_path)
    test_df = pd.read_csv(test_path)
    return train_df, test_df


def split_features_label(df: pd.DataFrame):
    """
    Separates the input feature matrix from the binary label and multiclass category.
    
    Parameters:
        df (pd.DataFrame): Raw dataframe partition.
        
    Returns:
        tuple[pd.DataFrame, np.ndarray, pd.Series or None]:
            - X: Dataframe containing only input predictive features.
            - y: Numpy 1D binary array of ground truth labels (0 or 1).
            - attack_cat: Series containing specific threat classifications (DoS, Exploits, etc.) or None.
    """
    attack_cat = df["attack_cat"] if "attack_cat" in df.columns else None
    y = df[LABEL_COL].values
    
    # Drop non-feature columns if present
    X = df.drop(columns=[c for c in DROP_COLS + [LABEL_COL] if c in df.columns])
    return X, y, attack_cat


def preprocess(train_df: pd.DataFrame, test_df: pd.DataFrame, models_dir: str = "models"):
    """
    Executes end-to-end preprocessing: One-Hot Encoding + Standard Scaling.
    
    Workflow:
    1. Splits train and test DataFrames into feature matrices and target vectors.
    2. Identifies categorical vs. numeric feature columns.
    3. Fits OneHotEncoder on training categoricals and transforms both train & test.
    4. Fits StandardScaler (Z-score zero-mean unit-variance) on training numerics.
    5. Horizontally stacks numeric and categorical arrays into unified feature matrices.
    6. Persists fitted transformers (encoder.pkl, scaler.pkl) to the models directory.
    
    Parameters:
        train_df (pd.DataFrame): Training data partition.
        test_df (pd.DataFrame):  Testing data partition.
        models_dir (str): Directory where serialized pickle transformers will be stored.
        
    Returns:
        tuple: (X_train_processed, y_train, X_test_processed, y_test, test_attack_cat)
    """
    os.makedirs(models_dir, exist_ok=True)

    # Step 1: Split raw features from target classifications
    X_train, y_train, _ = split_features_label(train_df)
    X_test, y_test, test_attack_cat = split_features_label(test_df)

    # Step 2: Separate categorical and numeric column subsets
    cat_cols = [c for c in CATEGORICAL_COLS if c in X_train.columns]
    num_cols = [c for c in X_train.columns if c not in cat_cols]

    # Step 3: Categorical One-Hot Encoding (Fit on Train only, Ignore unseen test categories)
    encoder = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
    encoder.fit(X_train[cat_cols])

    train_cat_encoded = encoder.transform(X_train[cat_cols])
    test_cat_encoded = encoder.transform(X_test[cat_cols])

    # Step 4: Numeric Feature Scaling (Fit on Train only: computes mean and standard deviation)
    scaler = StandardScaler()
    scaler.fit(X_train[num_cols])

    train_num_scaled = scaler.transform(X_train[num_cols])
    test_num_scaled = scaler.transform(X_test[num_cols])

    # Step 5: Horizontal Stacking (Feature Fusion)
    # Concatenates normalized numeric features with one-hot sparse indicators
    X_train_processed = np.hstack([train_num_scaled, train_cat_encoded])
    X_test_processed = np.hstack([test_num_scaled, test_cat_encoded])

    # Step 6: Serialize fitted preprocessors for real-time inference in production
    joblib.dump(encoder, os.path.join(models_dir, "encoder.pkl"))
    joblib.dump(scaler, os.path.join(models_dir, "scaler.pkl"))

    return X_train_processed, y_train, X_test_processed, y_test, test_attack_cat


if __name__ == "__main__":
    # Test script execution standalone
    train_path = "data/UNSW_NB15_training-set.csv"
    test_path = "data/UNSW_NB15_testing-set.csv"
    
    if os.path.exists(train_path) and os.path.exists(test_path):
        train_df, test_df = load_data(train_path, test_path)
        X_train, y_train, X_test, y_test, test_attack_cat = preprocess(train_df, test_df)
        print("[Preprocessing Complete]")
        print("  Train Feature Matrix Shape:", X_train.shape, "| Train Label Distribution:", np.bincount(y_train))
        print("  Test Feature Matrix Shape: ", X_test.shape,  "| Test Label Distribution: ", np.bincount(y_test))
    else:
        print("[Warning] Benchmark CSV files not found in data/ directory. Run download script first.")

