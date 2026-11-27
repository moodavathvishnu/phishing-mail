import logging
import time
from typing import Dict, Any, Optional, List
from collections import deque

# Standard logger for agent telemetry
logger = logging.getLogger("agentic_phishing.agents")

# In-memory circular buffer for telemetry inspection (last 200 events)
_AGENT_METRICS_HISTORY: deque = deque(maxlen=200)

def log_agent_metric(
    agent: str,
    latency_ms: float,
    score: float,
    used_llm: bool,
    fallback_used: bool,
    json_parse_status: str,
    model: Optional[str] = None,
    details: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Emits a structured log for an autonomous agent execution.
    Tracks:
      - agent: Agent name
      - latency_ms: Agent execution duration in milliseconds
      - score: Calculated threat / risk score
      - used_llm: Whether an LLM was successfully queried
      - fallback_used: Whether a heuristic / rule fallback was triggered
      - json_parse_status: SUCCESS, FAILED, or N/A / SKIPPED
      - model: Specific model used or N/A
    """
    norm_json_parse = str(json_parse_status).upper()
    if norm_json_parse not in ["SUCCESS", "FAILED", "N/A", "SKIPPED"]:
        norm_json_parse = "N/A"

    metric: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agent": str(agent),
        "latency_ms": round(float(latency_ms), 2),
        "score": round(float(score), 3),
        "used_llm": bool(used_llm),
        "fallback_used": bool(fallback_used),
        "json_parse_status": norm_json_parse,
        "model": str(model or ("heuristic" if fallback_used else ("N/A" if not used_llm else "unknown"))),
        "details": str(details or "")
    }

    if extra:
        metric["extra"] = extra

    _AGENT_METRICS_HISTORY.append(metric)

    mode_label = "LLM" if used_llm else ("FALLBACK" if fallback_used else "DETERMINISTIC")
    
    # High-visibility structured log line for console and log scrapers
    log_line = (
        f"[AGENT METRIC] agent=\"{metric['agent']}\" | "
        f"latency_ms={metric['latency_ms']:.1f} | "
        f"score={metric['score']} | "
        f"mode={mode_label} (used_llm={metric['used_llm']}, fallback={metric['fallback_used']}) | "
        f"json_parse={metric['json_parse_status']} | "
        f"model=\"{metric['model']}\""
    )
    if details:
        log_line += f" | details=\"{metric['details']}\""

    logger.info(log_line, extra={"agent_metric": metric})
    return metric

def get_recent_agent_metrics(limit: int = 50) -> List[Dict[str, Any]]:
    """Returns the most recent agent execution metrics."""
    return list(_AGENT_METRICS_HISTORY)[-limit:]

def clear_agent_metrics():
    """Clears metric history (useful for unit testing)."""
    _AGENT_METRICS_HISTORY.clear()
