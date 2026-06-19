"""Build a permissions-based dataset from CICAndMal2017 APKs.

This script walks through benign and malicious APK folders, extracts the
requested permissions from each APK using APKAnalyzer, and writes a CSV
that can be used by train_model.py.

Output CSV format (cicandmal2017_permissions.csv):
- Column "label": 0 = benign, 1 = malicious
- Remaining columns: one column per permission name
  (e.g. android.permission.INTERNET), values 0/1 per app.

Run from the project root:
    python build_permissions_dataset.py

Then run:
    python train_model.py

so the RiskClassifier can use the trained model.
"""

import os
import csv
from typing import Dict, List, Set, Tuple

from apk_analyzer import APKAnalyzer


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
OUTPUT_CSV = os.path.join(DATA_DIR, "cicandmal2017_permissions.csv")

# Paths for benign and malicious APKs based on your current dataset layout.
# Adjust these if you later add more subsets.
BENIGN_DIRS = [
    os.path.join(BASE_DIR, "dataset", "Benign_2015"),
]

MALWARE_DIRS = [
    os.path.join(BASE_DIR, "dataset", "Adware"),
    os.path.join(BASE_DIR, "dataset", "Scareware"),
    os.path.join(BASE_DIR, "dataset", "SMSmalware"),
    os.path.join(BASE_DIR, "dataset", "Ransomware"),  # may contain only CSVs; APKs will be auto-skipped
]


def find_apk_files(root_dir: str) -> List[str]:
    """Recursively find all .apk files under root_dir."""
    apk_paths: List[str] = []
    if not os.path.isdir(root_dir):
        return apk_paths

    for current_root, _dirs, files in os.walk(root_dir):
        for name in files:
            if name.lower().endswith(".apk"):
                apk_paths.append(os.path.join(current_root, name))
    return apk_paths


def analyze_apks(apk_paths: List[str], label: int) -> Tuple[List[Dict], Set[str]]:
    """Analyze a list of APKs and collect permissions and labels.

    Returns a tuple of:
    - list of app records: {"path", "label", "permissions"}
    - set of all permissions seen across these apps
    """
    apps: List[Dict] = []
    all_permissions: Set[str] = set()

    for idx, apk_path in enumerate(apk_paths, start=1):
        print(f"[INFO] ({idx}/{len(apk_paths)}) Analyzing {apk_path} ...")
        analyzer = APKAnalyzer(apk_path)
        result = analyzer.analyze()

        if not result.get("success"):
            print(f"[WARN] Failed to analyze {apk_path}: {result.get('error')}")
            continue

        perms = result.get("permissions") or []
        if not perms:
            print(f"[WARN] No permissions extracted from {apk_path}, skipping.")
            continue

        perm_set = set(perms)
        all_permissions.update(perm_set)

        apps.append({
            "path": apk_path,
            "label": label,
            "permissions": perm_set,
        })

    return apps, all_permissions


def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)

    # 1) Collect benign apps
    benign_apps: List[Dict] = []
    benign_permissions: Set[str] = set()

    for benign_dir in BENIGN_DIRS:
        benign_apks = find_apk_files(benign_dir)
        if not benign_apks:
            print(f"[WARN] No APKs found in benign directory: {benign_dir}")
            continue
        print(f"[INFO] Found {len(benign_apks)} benign APKs under {benign_dir}")
        apps, perms = analyze_apks(benign_apks, label=0)
        benign_apps.extend(apps)
        benign_permissions.update(perms)

    # 2) Collect malicious apps (all malware categories share label 1)
    malware_apps: List[Dict] = []
    malware_permissions: Set[str] = set()

    for malware_dir in MALWARE_DIRS:
        malware_apks = find_apk_files(malware_dir)
        if not malware_apks:
            print(f"[WARN] No APKs found in malware directory: {malware_dir}")
            continue
        print(f"[INFO] Found {len(malware_apks)} malicious APKs under {malware_dir}")
        apps, perms = analyze_apks(malware_apks, label=1)
        malware_apps.extend(apps)
        malware_permissions.update(perms)

    all_apps = benign_apps + malware_apps
    if not all_apps:
        print("[ERROR] No apps were successfully analyzed. Nothing to write.")
        return

    # Build global permission list across benign and malicious apps
    all_permissions: Set[str] = benign_permissions.union(malware_permissions)
    if not all_permissions:
        print("[ERROR] No permissions were extracted from any APKs.")
        return

    # Sort permissions for a stable column order
    permission_list: List[str] = sorted(all_permissions)
    print(f"[INFO] Total apps kept: {len(all_apps)}")
    print(f"[INFO] Unique permissions: {len(permission_list)}")

    # 3) Write CSV
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        header = ["label"] + permission_list
        writer.writerow(header)

        for app in all_apps:
            perm_set = app["permissions"]
            row = [app["label"]]
            row.extend(1 if perm in perm_set else 0 for perm in permission_list)
            writer.writerow(row)

    print(f"[INFO] Wrote permissions dataset to {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
