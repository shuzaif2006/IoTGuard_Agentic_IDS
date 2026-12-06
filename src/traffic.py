"""Demo rows sampled from the held-out CICIoT2023 examples."""
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE_PATH = ROOT / "artifacts" / "demo_profiles.json"


def sample_profile(label: int) -> dict:
    """Choose an actual held-out CICIoT2023 feature row for the UI walkthrough."""
    if not PROFILE_PATH.exists():
        raise FileNotFoundError("Held-out dataset examples are missing. Run python train_model.py first.")
    profiles = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
    matches = [profile for profile in profiles if int(profile["label"]) == int(label)]
    if not matches:
        raise ValueError("No held-out samples for that label. Re-train with more CICIoT2023 rows/files.")
    return random.choice(matches)
