# Final Review Presentation Guide

## 45-second project description

IoTGuard is a prototype IoT network intrusion detection and investigation system. It loads numeric flow features from processed CICIoT2023 CSVs, applies a Random Forest to flag suspicious behavior, and records the event. For a flagged event, a LangGraph agent uses an LLM to decide which read-only evidence tools to call: inspect the features, retrieve local IoT security notes, and check prior events for the same device. It then gives an evidence-based advisory report for a human to review. The model is evaluated on held-out CICIoT2023 records, preferably split by source CSV file; this remains a benchmark prototype, not a production-validated IDS.

## The problem and its relevance

IoT devices such as network cameras, locks, sensors, and meters have network interfaces and can be compromised. A compromised device can be used for unauthorized access, data theft, scanning, flooding, or as a foothold into other systems. Detecting unusual traffic relative to expected device behavior is a relevant defensive problem.

The project's specific contribution is a demonstration of a **two-stage workflow**: a supervised model raises candidate traffic alerts, then an agent gathers context and explains what should be checked. The agent does not decide that an attack is confirmed and cannot take disruptive actions.

## What “Agentic AI” means here

The LLM-enabled mode is agentic because the model receives an investigation goal, can select among tools, observes tool results, may call further tools, and then prepares a final response. LangGraph runs the bounded ReAct loop. The tools are:

1. **Device Behavior Agent** — checks packet-window rate, TTL, TCP flags, and timing against simple reference rules.
2. **Threat Context Agent** — retrieves relevant passages from the bundled IoT security notes.
3. **Device History Agent** — reads earlier saved windows for that device from SQLite.
4. **Investigation Coordinator Agent** — Gemini calls the three specialist tools, combines their outputs, and writes a cautious analyst brief.

The Gemini coordinator uses a bounded LangGraph tool loop. The three local specialists run first and return visible evidence. The coordinator is labeled `llm_tool_calling` only after it has consulted all three specialists and returned a final report. If Gemini is unavailable, specialist evidence still appears, but the coordinator is clearly labeled as a deterministic fallback; that fallback is **not** an LLM agent. Use **Test Gemini agent** in the dashboard to test the real tool loop with synthetic data before the demo.

## Suggested live demonstration

1. Show the live monitoring panel and confirm the API/model and SQLite status.
2. Select the Wi-Fi interface, enter an authorized target device IP, start capture, and generate traffic for that endpoint. If no board is available, use the laptop-IP shortcut and clearly describe it as laptop traffic, not IoT hardware traffic.
3. Show capture windows appearing in the event table and the SQLite event count increasing.
4. Select an event and discuss the measured features, model score, and, if flagged, the agent mode, tools, and advisory report.
5. Stop capture. Optionally run a held-out benchmark sample to compare a known dataset label.
6. Close with feature-mapping and validation limits.

If the LLM provider is unavailable, do not describe the live fallback report as an LLM-generated agent investigation. You can still show the detector and clearly state that the agent runtime requires provider configuration.

## Questions professors may ask

### Does an IoT intrusion always change a camera's video?

No. An attacker may view or copy the stream, disable the camera, change settings, or use the camera to send attack traffic while the scene in the video remains unchanged. This project sees network summaries only; it cannot tell whether video frames or recordings were edited.

### Is the reported accuracy real-world accuracy?

The current score is measured on the selected CICIoT2023 records. The split is by source CSV file when both classes remain represented; the evaluation JSON records the split used. This is more meaningful than scores on generated profiles, but it still does not establish performance on a deployed network. A next evaluation would test on an independent dataset or authorized captures and report false-positive and false-negative rates.

### Why use an ML model and an agent?

The classifier provides a consistent first-pass score over numeric flow features. The agent is downstream: it gathers context from multiple tools and produces a readable investigation brief. The agent does not replace the classifier and does not turn a model flag into a confirmed incident.

### What makes the investigation agent different from a fixed chain of functions?

In configured mode, the LLM chooses which read-only tools to call in response to the event, reads each result, and decides whether more context is needed before it summarizes. LangGraph bounds and orchestrates that tool-use loop. The rules fallback is static and should be described separately.

### Is it safe to let the agent respond automatically?

No. It has no response-action tools. A human must validate the finding. Network isolation requires authorization, production controls, and much stronger validation than this demo provides.

## Limitations and next steps

- The model uses a selected feature subset from CICIoT2023. Interpret metrics only for the recorded dataset and split.
- Live capture is IPv4 metadata-only for a selected interface and device IP. Its aggregates do not reproduce CICIoT2023 feature extraction, so live classifier scores are experimental; normal laptop Wi-Fi often cannot see another device's unicast traffic. Events are persisted in local SQLite, not a distributed production database.
- The local retrieval tool uses lexical matching over a small bundled knowledge file, not a vector database.
- The service is a local single-user prototype without API authentication or encrypted database storage.
- A useful next step is evaluation on an independent labeled IoT traffic dataset with the same feature extraction, including precision, recall, false-positive rate, calibration, and per-attack analysis.
