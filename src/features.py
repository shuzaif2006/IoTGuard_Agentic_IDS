"""One CICIoT2023 feature schema shared by training and online inference."""

# Canonical Python/API names and their header names in CICIoT2023 capture CSVs.
CSV_FEATURE_COLUMNS = {
    "header_length": "Header_Length",
    "protocol_type": "Protocol Type",
    "time_to_live": "Time_To_Live",
    "rate": "Rate",
    "fin_flag_number": "fin_flag_number",
    "syn_flag_number": "syn_flag_number",
    "rst_flag_number": "rst_flag_number",
    "psh_flag_number": "psh_flag_number",
    "ack_flag_number": "ack_flag_number",
    "total_size": "Tot size",
    "inter_arrival_time": "IAT",
}
FEATURES = list(CSV_FEATURE_COLUMNS)


def event_features(event: dict) -> dict[str, float]:
    """Project a validated CICIoT2023-compatible flow record onto model inputs."""
    return {name: float(event[name]) for name in FEATURES}


def normalize_header(name: str) -> str:
    """Normalize harmless case/space differences in downloaded CSV headers."""
    return "_".join(str(name).lstrip("\ufeff").strip().lower().split())


CSV_NORMALIZED_TO_FEATURE = {
    normalize_header(csv_name): feature
    for feature, csv_name in CSV_FEATURE_COLUMNS.items()
}
