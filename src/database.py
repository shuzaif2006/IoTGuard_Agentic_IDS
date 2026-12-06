"""Small SQLite event store for a single-machine demonstration."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.getenv("IOTGUARD_DB", str(ROOT / "data" / "iotguard.db")))


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def connection():
    """Commit/rollback and always close a SQLite connection."""
    conn = connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def initialize():
    with connection() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            device_id TEXT NOT NULL,
            scenario TEXT NOT NULL,
            features TEXT NOT NULL,
            prediction INTEGER NOT NULL,
            probability REAL NOT NULL,
            simulator_label INTEGER,
            investigation TEXT
        )""")


def save(event: dict, features: dict, prediction: int, probability: float,
         investigation: dict | None) -> dict:
    now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    with connection() as conn:
        cur = conn.execute("""INSERT INTO events
            (timestamp, device_id, scenario, features, prediction, probability, simulator_label, investigation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", (
            now, event["device_id"], event.get("scenario", "traffic window"),
            json.dumps(features), int(prediction), float(probability),
            None if event.get("label") is None else int(bool(event["label"])),
            json.dumps(investigation) if investigation else None))
        row_id = cur.lastrowid
    return {"id": row_id, "timestamp": now, "device_id": event["device_id"],
            "scenario": event.get("scenario", "traffic window"), "features": features,
            "prediction": int(prediction), "probability": round(float(probability), 4),
            "simulator_label": event.get("label"), "investigation": investigation}


def recent(limit: int = 100) -> list[dict]:
    with connection() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 500),)).fetchall()
    events = []
    for row in rows:
        item = dict(row)
        item["features"] = json.loads(item.pop("features"))
        item["investigation"] = json.loads(item.pop("investigation")) if item["investigation"] else None
        item["simulator_label"] = None if item["simulator_label"] is None else bool(item["simulator_label"])
        events.append(item)
    return events


def device_history(device_id: str, limit: int = 8) -> list[dict]:
    with connection() as conn:
        rows = conn.execute("""SELECT timestamp, scenario, prediction, probability, features
            FROM events WHERE device_id=? ORDER BY id DESC LIMIT ?""", (device_id, min(max(limit, 1), 20))).fetchall()
    return [{"timestamp": r["timestamp"], "scenario": r["scenario"],
             "prediction": "Model flagged" if r["prediction"] else "Model marked benign",
             "probability": r["probability"], "features": json.loads(r["features"])} for r in rows]


def statistics() -> dict:
    with connection() as conn:
        row = conn.execute("""SELECT COUNT(*) total,
            SUM(CASE WHEN prediction=1 THEN 1 ELSE 0 END) flagged,
            AVG(probability) mean_probability FROM events""").fetchone()
    return {"total": int(row["total"] or 0), "flagged": int(row["flagged"] or 0),
            "mean_probability": round(float(row["mean_probability"] or 0), 4)}


def storage_status() -> dict:
    """Report whether the local SQLite event store is reachable and populated."""
    with connection() as conn:
        conn.execute("SELECT 1").fetchone()
        row = conn.execute("SELECT COUNT(*) AS total FROM events").fetchone()
    return {"backend": "SQLite", "connected": True,
            "event_count": int(row["total"]), "persistent": True}


def clear():
    with connection() as conn:
        conn.execute("DELETE FROM events")
