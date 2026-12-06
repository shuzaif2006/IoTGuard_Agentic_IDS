# IoTGuard Agentic IDS

**IoTGuard** classifies IoT network-flow feature records and investigates flagged records with a bounded, tool-using LangGraph agent. The training pipeline reads CICIoT2023's per-capture CSV files; those files may not contain a label column, so the loader uses the dataset's class-folder name as the label when needed. You must obtain and extract those files before training; the project does not redistribute the dataset.

## What the project demonstrates

- A Random Forest classifies eleven numeric features selected from CICIoT2023's processed CSV schema.
- A FastAPI service accepts traffic-window summaries, records results in SQLite, and exposes a local dashboard.
- The dashboard can start and stop an Npcap/Scapy capture worker for a selected interface and IPv4 device, then show new predictions and the persistent SQLite history.
- Capture summarizes IPv4 packet metadata only; it does not store packet payloads or PCAP files.
- On a flagged event, three named specialist agents inspect device behavior, retrieve local threat context, and review prior SQLite history. A bounded LangGraph Gemini coordinator calls those specialists and synthesizes their evidence using LangChain's Gemini-native integration so Gemini thought signatures survive tool-call turns.
- The agent returns an evidence-oriented advisory report. It has no tool that blocks, isolates, or reconfigures devices.
- If Gemini is unavailable, the specialist evidence is still shown and the coordinator reports a clearly labelled `rules_fallback`; that mode is not the LLM agent. **Test Gemini agent** runs a synthetic diagnostic without storing an event.

## Run locally on Windows

Use Python 3.11, 3.12, or 3.13. First request/download the **processed CSV** data from the [official CICIoT2023 page](https://www.unb.ca/cic/datasets/iotdataset-2023.html) and extract its CSV directory. The download page may request contact details. The feature CSVs are sufficient; the much larger PCAP archive is not needed for this implementation. The dataset can remain outside this project folder; provide its location with `--data-dir` when training.

```powershell
cd IoTGuard_Agentic_IDS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Train and evaluate (change the path to the folder containing the class subfolders):

```powershell
python train_model.py --data-dir "D:\IoT-Datasets\CICIoT2023\CSV"
uvicorn src.api:app --reload --host 127.0.0.1 --port 8081
```

Open [http://127.0.0.1:8081](http://127.0.0.1:8081). The dashboard contains live capture controls, a continuously refreshed SQLite event list, and an investigation panel. The API is documented at [http://127.0.0.1:8081/docs](http://127.0.0.1:8081/docs). Model, schema metadata, held-out demo rows, and evaluation results appear under `artifacts/`; persistent event history is stored in `data/iotguard.db`.

## Enable the actual LLM tool-using agent

Copy the example configuration and set your Gemini API key:

```powershell
Copy-Item .env.example .env
notepad .env
```

Set `GEMINI_API_KEY` in `.env` or Windows Environment Variables, then launch with `./start_iotguard.ps1`. The launcher selects `gemini-3.5-flash-lite`; `/api/agent/status` reports the selected model, and **Test Gemini agent** verifies tool calling. **Do not commit `.env`.** The configured model receives device labels, feature values, and recent event history. Keep demo data local unless you are authorized to share it with the provider.

## Demo workflow

1. Start the API and open the dashboard. Confirm the header says the API/model are online and the database card says SQLite is connected.
2. In **Live network monitoring**, choose the Wi-Fi interface (or the interface receiving authorized test traffic), enter the target IPv4 and a device label, then click **Start capture**.
3. Generate authorized traffic from/to that target. Capture windows appear in the log; event records refresh automatically and persist in SQLite after a server restart.
4. Select an event and explain its numeric features, classifier score, and, if flagged, investigation-agent evidence and human checks.
5. Use a held-out CICIoT2023 benchmark sample only when you need a known benign/attack label comparison; it is separate from live capture.
6. Stop capture. Explain that live features are approximate and predictions are experimental; ordinary laptop browsing can be flagged and this is not a confirmed intrusion detector for arbitrary networks.

## Architecture

```mermaid
flowchart LR
    UI[Dashboard: live controls, events, investigation] --> CAPM[Capture manager]
    CAPM -->|start and stop| CAP[Scapy/Npcap selected interface and IP]
    CAP -->|metadata window only| API[FastAPI ingestion]
    UI -->|benchmark sample, optional| API
    API --> FE[Feature mapping]
    FE --> RF[Random Forest classifier]
    RF -->|Benign| DB[(SQLite event history)]
    RF -->|Flagged| DA[Device Behavior Agent]
    DA --> TC[Threat Context Agent]
    TC --> HA[Device History Agent]
    HA --> LG[Investigation Coordinator · LangGraph]
    LG -->|tool calls| DA
    LG -->|tool calls| TC
    LG -->|tool calls| HA
    LG --> LLM[Gemini tool-calling model]
    LLM --> R[Advisory report, human review required]
    R --> DB
    DB --> UI
```

## Model and evaluation limits

`train_model.py` reads the processed CICIoT2023 CSVs in chunks and trains on eleven numeric CIC features available in the per-capture files. When a CSV contains an explicit label column, it is used; otherwise, the class-directory name supplies the benign/attack label. The default loader samples rows per chunk/class to control memory use. Evaluation holds out source CSV files when both classes remain represented; if the file layout prevents that, it records a stratified row-split fallback in `artifacts/evaluation.json`. The report includes the split method, confusion matrix, precision/recall/F1, and ROC-AUC. Results measure only the selected CICIoT2023 data and feature pipeline; they are not a production guarantee. Labels are stored for comparison and are not passed as model inputs. The demo routes use actual held-out rows saved during training.

The model and live API share the feature list in `src/features.py`. If you use a different dataset or a live packet extractor, you must map it to those exact features or update both training and inference together. The `--data-dir` argument can point to another extraction location; `--chunk-size`, `--sample-per-chunk-class`, `--max-rows-per-file`, and `--max-rows-per-class` control resource use.

## Optional live packet metadata capture (Windows)

Install [Npcap](https://npcap.com/#download) on the Windows machine and refresh dependencies in the project virtual environment (`python -m pip install -r requirements.txt`). Start the API first. In a second PowerShell window, list interfaces:

```powershell
.\.venv\Scripts\python.exe capture_packets.py --list-interfaces
```

Then choose the exact interface name and the IoT device's IPv4 address. The API URL below uses port 8081; change it if your Uvicorn server uses another port.

```powershell
.\.venv\Scripts\python.exe capture_packets.py --interface "Wi-Fi" --device-ip 192.168.1.50 --device-id "air-sensor-01" --api-url http://127.0.0.1:8081/api/events
```

Stop with **Ctrl+C**. Depending on Npcap and Windows configuration, PowerShell may need to run as Administrator. Capturing only sees traffic that reaches the selected interface: a laptop connected to ordinary switched Wi-Fi usually cannot see unicast packets exchanged between another IoT device and the access point. For a review demo, use a device on the same host, an authorized mirrored/router capture, or another supported capture point. Capture only traffic you own or are authorized to monitor.

For a mirrored Ethernet port that delivers frames addressed to another MAC, add `--promisc`; this can require administrator rights. It does not make a normal Wi-Fi adapter see traffic it never receives.

The script filters for the selected IPv4 host and computes numeric window aggregates in memory. It never retains packet payloads, credentials, video, or PCAP files. The eleven input names match the model schema, but the live formulas (mean IP header length, most common protocol, average TTL and packet size, packet rate, TCP flag proportions, and mean inter-packet gap in seconds) are a simple prototype. They are **not** the CICIoT2023 flow extractor's exact definitions or units. Because the classifier was trained on CICIoT2023's processed flow features, live predictions are experimental and must not be presented as validated detection performance. Robust evaluation requires a compatible live-flow feature extractor and representative labeled traffic.

The dashboard's **Use this laptop's IP** shortcut is a no-hardware demonstration mode. It records this computer's own traffic associated with that interface; it does not turn the laptop into an IoT sensor or reveal other clients' Wi-Fi traffic. The API persists every accepted event in `data/iotguard.db` (SQLite); the dashboard displays its connection state, record count, and recent records.

The project consumes summarized flow features, not packet payloads or video frames. It can raise a traffic anomaly for a camera, but it cannot identify whether people or objects in a video have been edited. Video integrity would need separate stream/recording inspection and cryptographic provenance checks.

## Security and scope

This project is a classroom prototype. Do not expose its local API to the public internet or use its output to automatically isolate production devices. The API has no user authentication, and local SQLite is not encrypted. Add network access controls, authentication, retention rules, authorization, and a real-world validation process before considering any shared deployment.

For a concise project walkthrough, architecture explanation, and likely review questions, see [`docs/PRESENTATION_GUIDE.md`](docs/PRESENTATION_GUIDE.md).
