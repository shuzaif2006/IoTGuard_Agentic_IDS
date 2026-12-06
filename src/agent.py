"""Specialist IoT evidence agents coordinated by a Gemini/LangGraph agent."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from src.database import device_history

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_TOOLS = {
    "inspect_device_behavior",
    "search_threat_context",
    "review_device_history",
}


def _local_findings(event: dict) -> tuple[str, list[str]]:
    evidence = []
    if event["rate"] > 117.38:
        evidence.append("Rate is above the CICIoT2023-wide 75th-percentile reference; this is not a device-specific baseline.")
    if event["time_to_live"] == 0:
        evidence.append("TTL is zero; verify the capture and packet condition.")
    if event["fin_flag_number"] > .5:
        evidence.append("FIN-flag value is high; interpret it with the flow and known device behavior.")
    if event["syn_flag_number"] > .5:
        evidence.append("SYN-flag value is high; a connection burst is one possible explanation.")
    if event["rst_flag_number"] > .5:
        evidence.append("RST-flag value is high; inspect connection failures and network health.")
    if event["psh_flag_number"] > .5:
        evidence.append("PSH-flag value is high; inspect the surrounding flow pattern.")
    if event["inter_arrival_time"] <= 0:
        evidence.append("Inter-arrival time is zero or non-positive; verify the input window.")
    if not evidence:
        evidence.append("No simple threshold indicator stood out in this feature window.")
    return "Traffic feature review", evidence


def _retrieve(query: str) -> list[str]:
    content = (ROOT / "src" / "knowledge.md").read_text(encoding="utf-8")
    terms = {term.lower() for term in re.findall(r"[a-zA-Z0-9]+", query) if len(term) > 2}
    sections = [section.strip() for section in re.split(r"\n(?=## )", content) if section.strip()]
    ranked = sorted(((sum(term in section.lower() for term in terms), section)
                     for section in sections), key=lambda item: item[0], reverse=True)
    matches = [section[:700] for score, section in ranked[:3] if score]
    return matches or ["No matching passage found in the bundled local IoT security notes."]


def run_specialist_agents(event: dict) -> list[dict]:
    """Run the local device, threat-context, and history specialists for every alert."""
    _, feature_evidence = _local_findings(event)
    device_report = {
        "name": "Device Behavior Agent",
        "type": "local feature analysis",
        "status": "completed",
        "summary": "Checked this window's rate, TTL, TCP flags, and packet timing against simple reference rules.",
        "evidence": feature_evidence,
    }

    query = "IoT device network intrusion traffic scanning flooding connection rate TCP flags"
    context = _retrieve(query)
    threat_report = {
        "name": "Threat Context Agent",
        "type": "local knowledge retrieval",
        "status": "completed",
        "summary": f"Searched the bundled IoT security notes and returned {len(context)} relevant passage(s).",
        "evidence": context,
    }

    history = device_history(event["device_id"], limit=8)
    if history:
        history_evidence = [
            f"{row['timestamp']}: {row['prediction']} · score {row['probability']:.1%}"
            for row in history
        ]
        history_summary = f"Reviewed {len(history)} earlier saved window(s) for this device."
    else:
        history_evidence = ["No earlier saved events exist for this device label."]
        history_summary = "Checked SQLite history; this is the first stored event for this device label."
    history_report = {
        "name": "Device History Agent",
        "type": "SQLite history review",
        "status": "completed",
        "summary": history_summary,
        "evidence": history_evidence,
    }
    return [device_report, threat_report, history_report]


def _content_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        text = content.get("text")
        return text.strip() if isinstance(text, str) else ""
    if isinstance(content, list):
        # Gemini can return content blocks with provider metadata (including
        # encrypted thought signatures). Only pass visible text to the UI.
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "\n".join(part for part in parts if part).strip()
    return ""


def _llm_investigate(event: dict, probability: float,
                     specialist_reports: list[dict]) -> dict | None:
    # Use Gemini's native LangChain adapter. ChatOpenAI's OpenAI-compatible
    # adapter drops Gemini's provider-specific thought signatures on tool-call
    # replay, which makes Gemini 3/4 reject the next turn with HTTP 400.
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key and "generativelanguage.googleapis.com" in os.getenv("OPENAI_BASE_URL", ""):
        # Compatibility with older launch scripts that mapped Gemini to OPENAI_*.
        api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return None

    from langchain_core.tools import tool
    from langchain_google_genai import ChatGoogleGenerativeAI
    from langgraph.prebuilt import create_react_agent

    @tool
    def inspect_device_behavior(focus: str) -> str:
        """Ask the Device Behavior Agent to inspect the observed numeric features."""
        return json.dumps(specialist_reports[0], ensure_ascii=False)

    @tool
    def search_threat_context(query: str) -> str:
        """Ask the Threat Context Agent to retrieve local IoT security guidance for a query."""
        passages = _retrieve(query)
        return json.dumps({"agent": specialist_reports[1]["name"], "passages": passages}, ensure_ascii=False)

    @tool
    def review_device_history(question: str) -> str:
        """Ask the Device History Agent to retrieve prior SQLite windows for this device."""
        return json.dumps(specialist_reports[2], ensure_ascii=False)

    model_name = os.getenv("GEMINI_MODEL", os.getenv("OPENAI_MODEL", "gemini-3.5-flash-lite"))
    # Bound provider waits so the dashboard can show a fallback instead of
    # leaving an investigation request hanging through repeated retries.
    model = ChatGoogleGenerativeAI(model=model_name, google_api_key=api_key,
                                   thinking_level="minimal", retries=0,
                                   request_timeout=25)
    system_prompt = (
        "You are the Investigation Coordinator Agent in a read-only IoT IDS. You coordinate three evidence "
        "specialists: Device Behavior Agent, Threat Context Agent, and Device History Agent. Call each of their "
        "tools exactly once before writing the final brief. Use only returned evidence. Call classifier outputs "
        "'model flags' or 'anomaly candidates', never confirmed intrusions unless independently verified. Separate "
        "observations from hypotheses; mention benign explanations and uncertainty. When data_source says live "
        "packet capture, state that its approximate window features differ from CICIoT2023 flow features and that "
        "ordinary browsing can be flagged; do not infer malicious intent from the score or device name. This system sees numeric packet metadata "
        "only: do not claim camera video was inspected or changed. Do not recommend automatic blocking or isolation. "
        "Return a concise analyst report with: assessment, observed evidence, uncertainty, and human verification steps."
    )
    graph = create_react_agent(model, [inspect_device_behavior, search_threat_context,
                                       review_device_history], prompt=system_prompt)
    result = graph.invoke({"messages": [("user", f"Coordinate an investigation for device {event['device_id']} "
                                         f"in scenario {event['scenario']}. The classifier attack score is "
                                         f"{probability:.3f}. Observed summary: {json.dumps(event, ensure_ascii=False)}. "
                                         "Call all three specialist agents and synthesize their findings.")]},
                          config={"recursion_limit": 12})
    messages = result.get("messages", [])
    narrative = next((_content_text(message.content) for message in reversed(messages)
                      if getattr(message, "type", "") == "ai" and message.content
                      and not getattr(message, "tool_calls", [])), "")
    called_tools = {call.get("name") for message in messages
                    for call in (getattr(message, "tool_calls", []) or []) if call.get("name")}
    missing = REQUIRED_TOOLS - called_tools
    if missing:
        raise RuntimeError("Coordinator did not consult each specialist: " + ", ".join(sorted(missing)))
    if not narrative:
        raise RuntimeError("Coordinator returned no final investigation text")

    tool_evidence = [f"{getattr(message, 'name', 'evidence_tool')}: {_content_text(message.content)}"
                     for message in messages if getattr(message, "type", "") == "tool"]
    agent_reports = [dict(report) for report in specialist_reports]
    agent_reports.append({"name": "Investigation Coordinator Agent",
                          "type": "Gemini tool-calling synthesis", "status": "completed",
                          "summary": narrative, "evidence": [f"Consulted {name}." for name in sorted(called_tools)]})
    return {"agent_mode": "llm_tool_calling", "agent_model": model_name,
            "summary": narrative, "tool_evidence": tool_evidence,
            "agent_steps": [report["name"] for report in agent_reports],
            "agent_reports": agent_reports,
            "recommended_actions": ["Validate the evidence against known-good device behavior.",
                                    "Review gateway/device logs before deciding on a response."],
            "human_review_required": True}


def _extract_error(exc: Exception) -> str:
    """Extract provider error text from OpenAI/LangChain list or dict response bodies."""
    candidates = []
    body = getattr(exc, "body", None)
    if body is not None:
        candidates.append(body)
    response = getattr(exc, "response", None)
    if response is not None:
        try:
            candidates.append(response.json())
        except Exception:
            text = getattr(response, "text", None)
            if text:
                candidates.append(text)
    for candidate in candidates:
        if isinstance(candidate, str):
            candidate_text = candidate
        else:
            if isinstance(candidate, list):
                nodes = candidate
            else:
                nodes = [candidate]
            messages = []
            for node in nodes:
                if isinstance(node, dict):
                    error = node.get("error", node)
                    if isinstance(error, dict):
                        message = error.get("message") or error.get("detail")
                        if message:
                            messages.append(str(message))
            candidate_text = "; ".join(messages)
        if candidate_text:
            return candidate_text
    return str(exc)


def _safe_error(exc: Exception) -> str:
    detail = _extract_error(exc)
    detail = re.sub(r"(?i)bearer\s+\S+", "Bearer [redacted]", detail)
    detail = re.sub(r"AIza[0-9A-Za-z_-]{20,}", "[redacted API key]", detail)
    detail = " ".join(detail.split())[:400]
    lowered = detail.lower()
    if "valid api key" in lowered or "api key not valid" in lowered or "api_key_invalid" in lowered:
        return "Gemini rejected the API key. Create a valid Gemini API key, set GEMINI_API_KEY in Windows, then restart IoTGuard."
    if "quota" in lowered or "resource_exhausted" in lowered:
        return "Gemini quota/rate limit reached. Check the API key's project and quota, then retry."
    if "model" in lowered and ("not found" in lowered or "unsupported" in lowered):
        return f"Gemini rejected model '{os.getenv('GEMINI_MODEL', os.getenv('OPENAI_MODEL', 'gemini-3.5-flash-lite'))}'. Check the current Gemini model name. Provider detail: {detail}"
    return detail


def investigate(event: dict, probability: float) -> dict:
    """Run local specialist agents, then ask the Gemini coordinator to use them."""
    specialists = run_specialist_agents(event)
    try:
        llm_report = _llm_investigate(event, probability, specialists)
        if llm_report is not None:
            return llm_report
        provider_error = "GEMINI_API_KEY is not configured for the Investigation Coordinator Agent."
    except Exception as exc:
        provider_error = _safe_error(exc)

    kind, evidence = _local_findings(event)
    fallback_reports = [dict(report) for report in specialists]
    fallback_reports.append({
        "name": "Investigation Coordinator Agent",
        "type": "deterministic fallback", "status": "LLM unavailable",
        "summary": "Gemini did not complete tool-calling synthesis. Specialist evidence is shown separately below.",
        "evidence": [provider_error],
    })
    return {
        "agent_mode": "rules_fallback", "agent_model": None,
        "summary": (f"The classifier flagged this window ({probability:.1%} score). "
                    "Local specialist agents completed their evidence checks; the Gemini coordinator did not finish."),
        "tool_evidence": evidence, "candidate_pattern": kind,
        "agent_steps": [report["name"] for report in fallback_reports],
        "agent_reports": fallback_reports,
        "provider_error": provider_error,
        "recommended_actions": ["Compare with expected device behavior.",
                                "Review supporting gateway/device logs before making a decision."],
        "human_review_required": True,
    }
