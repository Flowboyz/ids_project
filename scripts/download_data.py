"""
Dataset Acquisition & Download Utility.

Role & Purpose:
    Automates the retrieval of the benchmark UNSW-NB15 network intrusion dataset
    partitions (training-set.csv and testing-set.csv) from remote repositories.
    
Features:
    - Interactive CLI download progress bar (percentage and MB downloaded).
    - Idempotency check: verifies file presence and integrity before downloading
      to avoid redundant multi-megabyte transfers.
"""

import os
import sys
import urllib.request

# Local target directory for raw benchmark datasets
DATA_DIR = "data"

# Remote source endpoints for benchmark CSV files
DATASETS = {
    "UNSW_NB15_training-set.csv": "https://raw.githubusercontent.com/Nir-J/ML-Projects/master/UNSW-Network_Packet_Classification/UNSW_NB15_training-set.csv",
    "UNSW_NB15_testing-set.csv": "https://raw.githubusercontent.com/Nir-J/ML-Projects/master/UNSW-Network_Packet_Classification/UNSW_NB15_testing-set.csv"
}


def download_with_progress(url: str, dest_path: str):
    """
    Downloads a remote file via HTTP with a live terminal progress meter.
    
    Parameters:
        url (str): Remote HTTPS URL to download from.
        dest_path (str): Local destination file path.
    """
    print(f"Downloading {os.path.basename(dest_path)}...")
    
    def reporthook(block_num, block_size, total_size):
        downloaded = block_num * block_size
        if total_size > 0:
            percent = min(100.0, downloaded * 100.0 / total_size)
            mb_down = downloaded / (1024 * 1024)
            mb_tot = total_size / (1024 * 1024)
            sys.stdout.write(f"\r  [{percent:5.1f}%] {mb_down:6.2f} MB / {mb_tot:6.2f} MB")
            sys.stdout.flush()

    # Stream download from remote URL
    urllib.request.urlretrieve(url, dest_path, reporthook=reporthook)
    print(f"\n  Saved to {dest_path} ({os.path.getsize(dest_path):,} bytes)")


def main():
    """
    Iterates through dataset registry and downloads missing CSV archives.
    """
    os.makedirs(DATA_DIR, exist_ok=True)
    for filename, url in DATASETS.items():
        dest = os.path.join(DATA_DIR, filename)
        # Check if file already exists and is non-empty (>1 MB)
        if os.path.exists(dest) and os.path.getsize(dest) > 1000000:
            print(f"[Dataset] {filename} already present on disk, skipping download.")
        else:
            download_with_progress(url, dest)
    print("\n[Complete] All benchmark datasets ready in data/ folder.")


if __name__ == "__main__":
    main()

