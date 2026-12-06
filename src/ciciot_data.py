"""Chunked loader for the processed CICIoT2023 CSV feature files."""
from pathlib import Path

import numpy as np
import pandas as pd

from src.features import CSV_NORMALIZED_TO_FEATURE, FEATURES, normalize_header

LABEL_ALIASES = {"label", "class", "attack", "target"}


def binary_label(value) -> int:
    """Map CIC's benign label to 0 and every labeled attack to 1."""
    text = str(value).strip().lower()
    if text in {"0", "0.0", "benign", "benigntraffic", "normal", "normaltraffic"}:
        return 0
    if text in {"1", "1.0", "attack", "malicious", "intrusion"}:
        return 1
    try:
        numeric = float(text)
        if numeric in (0.0, 1.0):
            return int(numeric)
    except ValueError:
        pass
    if "benign" in text or "normal" in text:
        return 0
    return 1


def load_ciciot_csvs(data_dir: Path, *, chunk_size: int = 100_000,
                     sample_per_chunk_class: int = 256,
                     max_rows_per_file: int = 5_000,
                     max_rows_per_class: int = 100_000,
                     random_state: int = 42) -> pd.DataFrame:
    """Read extracted feature CSVs without loading the full collection at once.

    Samples a bounded number of rows from each chunk and then caps each binary
    class. Each retained row carries its source file so evaluation can hold out
    whole capture files where the collection supports it.
    """
    files = sorted(Path(data_dir).rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found under {data_dir}")

    rng = np.random.default_rng(random_state)
    file_frames: list[pd.DataFrame] = []
    issues: list[str] = []
    for csv_path in files:
        try:
            headers = list(pd.read_csv(csv_path, nrows=0).columns)
        except Exception as exc:
            issues.append(f"{csv_path.name}: could not read header ({type(exc).__name__})")
            continue
        normalized = {name: normalize_header(name) for name in headers}
        source_label = next((name for name in headers if normalized[name] in LABEL_ALIASES), None)
        source_features = {
            name for name, norm in normalized.items()
            if norm in CSV_NORMALIZED_TO_FEATURE
        }
        present_features = {normalized[name] for name in source_features}
        absent = set(CSV_NORMALIZED_TO_FEATURE) - present_features
        path_label = None
        if source_label is None:
            relative_parts = csv_path.relative_to(Path(data_dir)).parts
            if len(relative_parts) >= 2:
                path_label = relative_parts[0]
        if (source_label is None and path_label is None) or absent:
            issues.append(f"{csv_path.name}: missing label/features {sorted(absent)}")
            continue
        usecols = source_features | ({source_label} if source_label is not None else set())
        rename = {source: CSV_NORMALIZED_TO_FEATURE[norm]
                  for source, norm in normalized.items() if norm in CSV_NORMALIZED_TO_FEATURE}
        if source_label is not None:
            rename[source_label] = "source_label"
        sampled_parts = []
        try:
            reader = pd.read_csv(csv_path, usecols=lambda col: col in usecols, chunksize=chunk_size)
            for chunk in reader:
                chunk = chunk.rename(columns=rename)
                if source_label is not None:
                    chunk = chunk.dropna(subset=["source_label"])
                    chunk["source_label"] = chunk["source_label"].astype(str).str.strip()
                else:
                    chunk["source_label"] = path_label
                chunk = chunk[~chunk["source_label"].str.lower().isin({"", "nan", "none"})]
                chunk["target"] = chunk["source_label"].map(binary_label)
                for feature in FEATURES:
                    chunk[feature] = pd.to_numeric(chunk[feature], errors="coerce")
                chunk[FEATURES] = chunk[FEATURES].replace([np.inf, -np.inf], np.nan)
                chunk = chunk.dropna(subset=FEATURES, how="all")
                for _, group in chunk.groupby("target", sort=False):
                    n = min(sample_per_chunk_class, len(group))
                    sampled_parts.append(group.sample(n=n, random_state=int(rng.integers(0, 2**31 - 1))))
        except Exception as exc:
            issues.append(f"{csv_path.name}: skipped after read error ({type(exc).__name__})")
            continue
        if sampled_parts:
            per_file = pd.concat(sampled_parts, ignore_index=True)
            if len(per_file) > max_rows_per_file:
                groups = list(per_file.groupby("target", sort=False))
                per_file = pd.concat([
                    group.sample(n=min(len(group), max(1, max_rows_per_file // len(groups))),
                                 random_state=int(rng.integers(0, 2**31 - 1)))
                    for _, group in groups
                ], ignore_index=True)
            per_file["source_file"] = csv_path.name
            file_frames.append(per_file)

    if not file_frames:
        detail = "\n".join(issues[:12])
        raise ValueError("No compatible CICIoT2023 CSVs were loaded. "
                         "Check that you extracted the processed CSV directory.\n" + detail)
    data = pd.concat(file_frames, ignore_index=True)
    groups = list(data.groupby("target", sort=False))
    data = pd.concat([
        group.sample(n=min(len(group), max_rows_per_class), random_state=random_state)
        for _, group in groups
    ], ignore_index=True)
    if data["target"].nunique() != 2:
        raise ValueError("The selected CICIoT2023 files must include both benign and attack labels.")
    data.attrs["source_files"] = int(data["source_file"].nunique())
    data.attrs["issues"] = issues[:30]
    return data
