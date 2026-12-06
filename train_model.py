"""Train/evaluate IoTGuard on the processed CICIoT2023 CSV features."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (classification_report, confusion_matrix,
                             roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import make_pipeline

from src.ciciot_data import load_ciciot_csvs
from src.features import FEATURES

ROOT = Path(__file__).resolve().parent
DEFAULT_DATA = ROOT / "data" / "ciciot2023" / "CSV"
ARTIFACTS = ROOT / "artifacts"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA,
                        help="Directory containing extracted CICIoT2023 processed CSV files")
    parser.add_argument("--chunk-size", type=int, default=100_000)
    parser.add_argument("--sample-per-chunk-class", type=int, default=256)
    parser.add_argument("--max-rows-per-file", type=int, default=5_000)
    parser.add_argument("--max-rows-per-class", type=int, default=100_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    data = load_ciciot_csvs(args.data_dir, chunk_size=args.chunk_size,
                            sample_per_chunk_class=args.sample_per_chunk_class,
                            max_rows_per_file=args.max_rows_per_file,
                            max_rows_per_class=args.max_rows_per_class,
                            random_state=args.seed)
    X = data[FEATURES]
    y = data["target"].to_numpy(dtype=int)
    groups = data["source_file"].to_numpy()

    # Prefer a capture-file holdout. This reduces train/test leakage between
    # nearby windows from one source file. Fall back only if the file layout
    # cannot put both target classes in both partitions.
    split_method = "source_file_group_holdout"
    split = None
    for seed in range(args.seed, args.seed + 30):
        candidate = next(GroupShuffleSplit(n_splits=1, test_size=.25,
                                           random_state=seed).split(X, y, groups))
        train_idx, test_idx = candidate
        if set(y[train_idx]) == {0, 1} and set(y[test_idx]) == {0, 1}:
            split = candidate
            break
    if split is None:
        split_method = "stratified_row_split_fallback"
        split = train_test_split(np.arange(len(y)), test_size=.25,
                                 random_state=args.seed, stratify=y)
    train_idx, test_idx = split
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    model = make_pipeline(
        SimpleImputer(strategy="median", keep_empty_features=True),
        RandomForestClassifier(n_estimators=250, min_samples_leaf=2,
                               class_weight="balanced_subsample",
                               random_state=args.seed, n_jobs=-1),
    )
    model.fit(X_train, y_train)
    predicted = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, list(model.classes_).index(1)]

    report = classification_report(y_test, predicted,
                                   target_names=["Benign", "Attack"],
                                   output_dict=True, zero_division=0)
    metrics = {
        "dataset": "CICIoT2023 processed feature CSVs",
        "source_directory": str(args.data_dir),
        "rows_sampled": int(len(data)),
        "source_files": int(data["source_file"].nunique()),
        "class_distribution": {"benign": int((y == 0).sum()),
                               "attack": int((y == 1).sum())},
        "split_method": split_method,
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "features": FEATURES,
        "classification_report": report,
        "confusion_matrix_labels": ["Benign", "Attack"],
        "confusion_matrix": confusion_matrix(y_test, predicted, labels=[0, 1]).tolist(),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "loader_notes": data.attrs.get("issues", []),
    }

    # The dashboard demo uses actual held-out feature rows, rather than creating
    # another synthetic feature distribution after training.
    demo_profiles = []
    heldout = data.iloc[test_idx]
    heldout_imputed = model.named_steps["simpleimputer"].transform(X_test)
    for label in (0, 1):
        candidate_positions = np.flatnonzero(y_test == label)
        if len(candidate_positions):
            n = min(40, len(candidate_positions))
            chosen_positions = np.random.default_rng(args.seed + label).choice(
                candidate_positions, size=n, replace=False)
            for position in chosen_positions:
                row = heldout.iloc[position]
                demo_profiles.append({
                    "label": label,
                    "source_label": str(row["source_label"]),
                    "features": {name: float(heldout_imputed[position, index])
                                 for index, name in enumerate(FEATURES)},
                })

    ARTIFACTS.mkdir(exist_ok=True)
    joblib.dump(model, ARTIFACTS / "iotguard_rf.joblib")
    (ARTIFACTS / "evaluation.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (ARTIFACTS / "model_metadata.json").write_text(json.dumps({
        "dataset": metrics["dataset"], "features": FEATURES,
        "target": "binary: benign=0, any labeled attack=1",
        "threshold": .5, "split_method": split_method,
    }, indent=2), encoding="utf-8")
    (ARTIFACTS / "demo_profiles.json").write_text(json.dumps(demo_profiles), encoding="utf-8")
    print(json.dumps({"model": str(ARTIFACTS / "iotguard_rf.joblib"),
                      "evaluation": str(ARTIFACTS / "evaluation.json"),
                      "rows_sampled": len(data), "split_method": split_method,
                      "source_files": int(data["source_file"].nunique()),
                      "confusion_matrix": metrics["confusion_matrix"],
                      "roc_auc": round(metrics["roc_auc"], 4),
                      "note": "Results measure held-out CICIoT2023 data only; they are not a production guarantee."},
                     indent=2))


if __name__ == "__main__":
    main()
