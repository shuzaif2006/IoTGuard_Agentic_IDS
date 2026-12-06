"""FastAPI service for the IoTGuard IDS and investigation demo."""
import os
import json
from pathlib import Path
from typing import Literal

import joblib
import pandas as pd
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")

from src.agent import investigate
from src.capture_manager import capture_interfaces, capture_manager
from src.database import clear, initialize, recent, save, statistics, storage_status
from src.features import FEATURES, event_features
from src.traffic import sample_profile
MODEL_PATH = ROOT / "artifacts" / "iotguard_rf.joblib"
METADATA_PATH = ROOT / "artifacts" / "model_metadata.json"
if not MODEL_PATH.exists() or not METADATA_PATH.exists():
    raise RuntimeError("CICIoT2023 model artifacts are missing. Download/extract the processed CSVs, "
                       "then run: python train_model.py")
MODEL_METADATA = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
if MODEL_METADATA.get("features") != FEATURES:
    raise RuntimeError("Model feature schema does not match src/features.py. Retrain with: python train_model.py")
model = joblib.load(MODEL_PATH)
THRESHOLD = float(MODEL_METADATA.get("threshold", 0.5))

app = FastAPI(title="IoTGuard Agentic IDS", version="1.0.0",
              description="Educational IoT traffic anomaly detection and agent-assisted investigation demo")


class TrafficEvent(BaseModel):
    device_id: str = Field(min_length=1, max_length=100)
    scenario: str = Field(default="traffic window", max_length=100)
    header_length: float = Field(ge=0)
    protocol_type: float = Field(ge=0)
    time_to_live: float = Field(ge=0)
    rate: float = Field(ge=0)
    fin_flag_number: float = Field(ge=0)
    syn_flag_number: float = Field(ge=0)
    rst_flag_number: float = Field(ge=0)
    psh_flag_number: float = Field(ge=0)
    ack_flag_number: float = Field(ge=0)
    total_size: float = Field(ge=0)
    inter_arrival_time: float = Field(ge=0)
    label: bool | None = None


class CaptureStart(BaseModel):
    interface: str = Field(min_length=1, max_length=512)
    device_ip: str = Field(min_length=1, max_length=45)
    device_id: str = Field(default="live-iot-device", min_length=1, max_length=100)
    api_url: str = Field(default="http://127.0.0.1:8081/api/events", max_length=500)
    window_seconds: float = Field(default=5.0, ge=0.2, le=300)
    min_packets: int = Field(default=3, ge=1, le=100000)


def process_event(raw: dict) -> dict:
    features = event_features(raw)
    matrix = pd.DataFrame([[features[name] for name in FEATURES]], columns=FEATURES)
    probability = float(model.predict_proba(matrix)[0, list(model.classes_).index(1)])
    prediction = int(probability >= THRESHOLD)
    # Keep both the held-out target and its source-label text out of model/agent context.
    investigation_event = {key: value for key, value in raw.items()
                           if key not in {"label", "scenario"}}
    investigation_event["scenario"] = "traffic event"
    scenario_text = str(raw.get("scenario", ""))
    if scenario_text.lower().startswith("live capture"):
        investigation_event["data_source"] = (
            "live packet capture; approximate packet-window aggregates that do not reproduce "
            "the CICIoT2023 flow-feature extraction")
    elif "CICIoT2023" in scenario_text:
        investigation_event["data_source"] = "held-out CICIoT2023 benchmark feature row"
    else:
        investigation_event["data_source"] = "dashboard demonstration event"
    report = investigate(investigation_event, probability) if prediction else None
    return save(raw, features, prediction, probability, report)


@app.on_event("startup")
def startup():
    initialize()


@app.on_event("shutdown")
def shutdown():
    capture_manager.shutdown()


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(ROOT / "web" / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "model_loaded": MODEL_PATH.exists(),
            "agent_provider_configured": bool(os.getenv("OPENAI_API_KEY"))}


@app.get("/api/capture/interfaces")
def capture_interface_list():
    try:
        return {"interfaces": capture_interfaces()}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/capture/status")
def capture_status():
    return capture_manager.status()


@app.post("/api/capture/start")
def capture_start(config: CaptureStart):
    try:
        return capture_manager.start(**config.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/capture/stop")
def capture_stop():
    return capture_manager.stop()


@app.get("/api/agent/status")
def agent_status():
    configured = bool(os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_API_KEY"))
    return {"mode": "configured_unverified" if configured else "rules_fallback",
            "key_present": configured,
            "provider": "Gemini Developer API · native integration",
            "model": os.getenv("GEMINI_MODEL", os.getenv("OPENAI_MODEL", "gemini-3.5-flash-lite")) if configured else None,
            "tools": ["inspect_device_behavior", "search_threat_context", "review_device_history"]}


@app.post("/api/agent/test")
def test_agent_connection():
    """Exercise the coordinator with synthetic data without storing a database event."""
    event = {
        "device_id": "synthetic-agent-diagnostic", "scenario": "synthetic connection diagnostic",
        "header_length": 20.0, "protocol_type": 6.0, "time_to_live": 64.0,
        "rate": 12.0, "fin_flag_number": 0.0, "syn_flag_number": 0.25,
        "rst_flag_number": 0.0, "psh_flag_number": 0.25, "ack_flag_number": 0.5,
        "total_size": 500.0, "inter_arrival_time": 0.04,
    }
    report = investigate(event, 0.75)
    return {"ok": report["agent_mode"] == "llm_tool_calling",
            "agent_mode": report["agent_mode"], "model": report.get("agent_model"),
            "provider_error": report.get("provider_error"),
            "summary": report.get("summary"),
            "agent_reports": report.get("agent_reports", [])}


@app.post("/api/events")
def ingest(event: TrafficEvent):
    return process_event(event.model_dump())


@app.post("/api/demo/{sample_kind}")
def demo(sample_kind: Literal["normal", "attack"],
         device_id: str = Query(default="cam-lobby-01", min_length=1, max_length=100)):
    try:
        profile = sample_profile(0 if sample_kind == "normal" else 1)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    event = {"device_id": device_id,
             "scenario": f"CICIoT2023 · {profile['source_label']}",
             **profile["features"],
             "label": bool(profile["label"])}
    return process_event(event)


@app.get("/api/events")
def list_events(limit: int = 100):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    return {"events": recent(limit)}


@app.get("/api/stats")
def stats():
    return statistics()


@app.get("/api/database/status")
def database_status():
    try:
        return storage_status()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"SQLite event store unavailable: {exc}") from exc


@app.get("/api/model/metrics")
def model_metrics():
    path = ROOT / "artifacts" / "evaluation.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Run python train_model.py to create evaluation metrics")
    import json
    return json.loads(path.read_text(encoding="utf-8"))


@app.delete("/api/events")
def delete_events():
    clear()
    return {"status": "cleared"}
