# Doctoral Research Notebooks: Model Training & Validation

This directory contains the reproducible computational notebook corresponding to Chapter 3 (Methodology) and Chapter 4 (Results & Discussion) of the dissertation:

> **Dissertation Title:** Development of an AI-Powered Model for Detection of Cybersecurity Attacks using Predictive Analytics  
> **Benchmark Dataset:** UNSW-NB15 Benchmark (257,673 network flows)  
> **Core Model:** Hybrid PCA-CNN-LSTM Deep Learning Classifier  

---

## Files in this Directory

| File | Description |
| :--- | :--- |
| [`01_UNSW_NB15_Model_Training_and_Evaluation.ipynb`](file:///c:/Users/afola/OneDrive/Desktop/zamy/projects/ids_project/notebooks/01_UNSW_NB15_Model_Training_and_Evaluation.ipynb) | Complete, 12-cell computational pipeline walking through raw flow ingestion, EDA, data leakage prevention, PCA variance maximization, 1D-CNN spatial convolution, LSTM temporal modeling, benchmark evaluation, and artifact serialization. |

---

## 12-Stage Reproducibility Pipeline

1. **Environment Setup:** Deterministic random seeds (`SEED=42`), library version validation.
2. **Dataset Loading:** Ingestion of 82,332 training flows and 175,341 testing flows from the UNSW-NB15 benchmark.
3. **Exploratory Data Analysis (EDA):** Statistical inspection of normal vs. attack flows, multi-class attack categories (DoS, Exploits, Reconnaissance, etc.).
4. **Leakage-Free Preprocessing:** Strict **Fit-on-Train-Only** rule using `OneHotEncoder` and `StandardScaler` to prevent lookahead bias.
5. **Dimensionality Reduction (PCA):** Reducing multicollinearity while preserving $\ge 95\%$ cumulative information variance.
6. **Tensor Reshaping:** Formatting tabular projections into 3D temporal tensors `(samples, 1, features)`.
7. **Hybrid Architecture Definition:** 1D-CNN (64 & 128 filters) + LSTM (100 & 50 units) + Dense Dropout (0.3) + Sigmoid.
8. **Model Optimization:** Adam optimizer, Binary Cross-Entropy loss, and Early Stopping.
9. **Convergence Dynamics:** Plots of Training vs. Validation Loss and Accuracy across epochs.
10. **Quantitative Benchmarking:** Held-out test evaluation yielding **82.58% Accuracy, 76.47% Precision, 98.75% Recall, and 86.19% F1-Score**.
11. **Diagnostic Evaluation:** Confusion Matrix heatmap and ROC-AUC curve.
12. **Production Serialization:** Exporting fitted objects (`model.keras`, `pca.pkl`, `scaler.pkl`, `encoder.pkl`) to `models/` for direct consumption by the live FastAPI SOC console.

---

## How to Run

### Option A: Running Locally in VS Code / Jupyter
1. Open the project in VS Code.
2. Select the virtual environment kernel: `.\.venv\Scripts\python.exe`.
3. Open `notebooks/01_UNSW_NB15_Model_Training_and_Evaluation.ipynb` and click **"Run All"**.
4. The notebook will detect pre-trained model weights in `models/` and evaluate instantly, or you can retrain from scratch.

### Option B: Running in Google Colab
1. Go to [Google Colab](https://colab.research.google.com).
2. Click **Upload** and upload `01_UNSW_NB15_Model_Training_and_Evaluation.ipynb`.
3. In the Colab file explorer (left sidebar), create a `data/` folder and upload `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv`.
4. Click **Runtime -> Run all**.
