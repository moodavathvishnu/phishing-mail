import json
import logging
import re
import requests
import time
from typing import Dict, Any, Optional
from backend.config import settings

logger = logging.getLogger("agentic_phishing.llm_client")

class CircuitBreaker:
    """
    Circuit breaker for external LLM endpoints.
    Trips on HTTP 429 (rate-limit) or request timeouts, entering a 3–5 minute cooldown.
    While tripped, API calls are bypassed immediately to prevent spamming, cleanly
    falling back to deterministic gatekeeper rules and heuristics.
    """
    def __init__(self, name: str, default_cooldown_seconds: int = 300):
        self.name = name
        self.default_cooldown_seconds = default_cooldown_seconds
        self.cooldown_until: float = 0.0
        self.consecutive_failures: int = 0

    @property
    def is_open(self) -> bool:
        """Returns True if the circuit is tripped (in cooldown) and calls should be skipped."""
        return time.time() < self.cooldown_until

    @property
    def remaining_cooldown(self) -> float:
        """Remaining cooldown seconds while circuit is open."""
        return max(0.0, self.cooldown_until - time.time())

    def trip(self, reason: str, duration: Optional[int] = None):
        """Trips circuit breaker into cooldown state."""
        duration_sec = duration or self.default_cooldown_seconds
        self.cooldown_until = time.time() + duration_sec
        self.consecutive_failures += 1
        mins = duration_sec // 60
        secs = duration_sec % 60
        time_str = f"{mins}m" if secs == 0 else f"{mins}m {secs}s"
        logger.warning(
            f"[{self.name} Circuit Breaker] TRIPPED due to {reason}. "
            f"Entering {time_str} cooldown until {time.strftime('%H:%M:%S', time.localtime(self.cooldown_until))}. "
            f"Cleanly falling back to rules & heuristics."
        )

    def record_success(self):
        """Resets failure counter on successful reasoning."""
        self.consecutive_failures = 0

class LLMClient:
    """
    Multi-Tiered Hybrid LLM Client:
    1. Local LLM (Ollama / LM Studio / LocalAI via localhost:11434 or localhost:1234)
    2. Cloud High-Availability Fallback (Groq / OpenAI) with Circuit Breaker
    3. Offline Embedded Neural Transformer (BERT + NLP Attention)
    """
    def __init__(self):
        self.use_local_llm = settings.USE_LOCAL_LLM
        self.local_llm_url = settings.LOCAL_LLM_URL or "http://localhost:11434/v1"
        self.local_llm_model = settings.LOCAL_LLM_MODEL or "llama3.2"
        
        self.openai_api_key = settings.OPENAI_API_KEY
        self.openai_model = settings.OPENAI_MODEL or "gpt-4o-mini"
        self.groq_api_key = settings.GROQ_API_KEY
        self.groq_model = settings.GROQ_MODEL
        self.fallback_model = settings.FALLBACK_MODEL
        self._local_offline = False

        # Circuit Breakers (3-5 min cooldown on 429/timeout to avoid API spamming)
        self.groq_breaker = CircuitBreaker("Groq Cloud LLM", default_cooldown_seconds=300)
        self.local_breaker = CircuitBreaker("Local LLM", default_cooldown_seconds=180)

        # Structured Telemetry of last query (used_llm, fallback_used, json_parse_status, etc.)
        self.last_telemetry: Dict[str, Any] = {
            "used_llm": False,
            "fallback_used": True,
            "json_parse_status": "N/A",
            "provider": None,
            "model": None,
            "latency_ms": 0.0,
            "error": None
        }

    @property
    def _groq_cooldown_until(self) -> float:
        return self.groq_breaker.cooldown_until

    @_groq_cooldown_until.setter
    def _groq_cooldown_until(self, val: float):
        self.groq_breaker.cooldown_until = val

    def query_json(self, system_prompt: str, user_prompt: str, temperature: float = 0.0) -> Optional[Dict[str, Any]]:
        """
        Executes a structured JSON prompt prioritizing Local LLM (Ollama),
        with seamless cloud / local neural fallback.
        """
        t0 = time.time()
        self.last_telemetry = {
            "used_llm": False,
            "fallback_used": True,
            "json_parse_status": "SKIPPED",
            "provider": None,
            "model": None,
            "latency_ms": 0.0,
            "error": None
        }

        # 1. Try Local LLM (Ollama / LM Studio / LocalAI)
        if self.use_local_llm and not self._local_offline and not self.local_breaker.is_open:
            local_res = self._query_local_llm(system_prompt, user_prompt, temperature)
            if local_res:
                return local_res
        elif self.use_local_llm and self.local_breaker.is_open:
            logger.info(
                f"Local LLM circuit breaker is OPEN ({self.local_breaker.remaining_cooldown:.1f}s cooldown remaining). "
                f"Bypassing to cloud LLM / heuristics."
            )

        # 2. Try Groq Cloud LLM (bypassed if circuit breaker is open)
        if self.groq_api_key and "your_groq" not in self.groq_api_key and not self.groq_breaker.is_open:
            headers = {
                "Authorization": f"Bearer {self.groq_api_key.strip()}",
                "Content-Type": "application/json"
            }
            models_to_try = [m for m in [self.groq_model, self.fallback_model] if m]
            models_to_try = list(dict.fromkeys(models_to_try))
            
            for model in models_to_try:
                if self.groq_breaker.is_open:
                    break

                payload = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: You MUST return a single JSON object. Do not wrap in markdown backticks."},
                        {"role": "user", "content": f"{user_prompt[:8000]}\nRespond strictly with valid JSON."}
                    ],
                    "response_format": {"type": "json_object"},
                    "temperature": temperature,
                    "max_tokens": 1024
                }

                try:
                    response = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=headers, json=payload, timeout=15.0)
                    if response.status_code == 200:
                        data = response.json()
                        content = data["choices"][0]["message"]["content"].strip()
                        parsed = self._safe_json_parse(content)
                        if parsed:
                            self.groq_breaker.record_success()
                            self.last_telemetry = {
                                "used_llm": True,
                                "fallback_used": False,
                                "json_parse_status": "SUCCESS",
                                "provider": "groq",
                                "model": model,
                                "latency_ms": round((time.time() - t0) * 1000, 2),
                                "error": None
                            }
                            logger.info(f"Successfully reasoned with Groq model {model}")
                            return parsed
                        logger.warning(f"Initial JSON parsing failed for Groq model {model}. Retrying once with strict JSON prompt...")
                    elif response.status_code == 429:
                        self.groq_breaker.trip("Rate limit (HTTP 429)", duration=300)
                        break
                    elif response.status_code == 413:
                        self.groq_breaker.trip("Payload too large (HTTP 413)", duration=300)
                        break
                    elif response.status_code == 400 and "json_validate_failed" in response.text:
                        logger.warning(f"Groq json_validate_failed for model {model}. Retrying once with strict JSON prompt...")
                    else:
                        logger.warning(f"Groq API returned {response.status_code}: {response.text[:200]}")
                        if response.status_code >= 500:
                            self.groq_breaker.trip(f"Server error (HTTP {response.status_code})", duration=180)
                            break
                except requests.exceptions.Timeout as e:
                    self.groq_breaker.trip(f"Request timeout on {model} (15.0s)", duration=300)
                    break
                except Exception as e:
                    self.groq_breaker.trip(f"Connection error on {model}: {e}", duration=240)
                    break

                # Retry once with a “Return ONLY valid JSON” prompt ONLY if circuit is not tripped
                if not self.groq_breaker.is_open:
                    try:
                        retry_payload = {
                            "model": model,
                            "messages": [
                                {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: Return ONLY valid JSON."},
                                {"role": "user", "content": f"{user_prompt[:8000]}\n\nReturn ONLY valid JSON."}
                            ],
                            "temperature": 0.0,
                            "max_tokens": 1024
                        }
                        retry_resp = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=headers, json=retry_payload, timeout=15.0)
                        if retry_resp.status_code == 200:
                            retry_content = retry_resp.json()["choices"][0]["message"]["content"].strip()
                            parsed = self._safe_json_parse(retry_content)
                            if parsed:
                                self.groq_breaker.record_success()
                                self.last_telemetry = {
                                    "used_llm": True,
                                    "fallback_used": False,
                                    "json_parse_status": "SUCCESS",
                                    "provider": "groq",
                                    "model": model,
                                    "latency_ms": round((time.time() - t0) * 1000, 2),
                                    "error": None
                                }
                                logger.info(f"Successfully recovered valid JSON on retry with Groq model {model}")
                                return parsed
                            self.last_telemetry["json_parse_status"] = "FAILED"
                        elif retry_resp.status_code == 429:
                            self.groq_breaker.trip("Rate limit on retry (HTTP 429)", duration=300)
                            break
                    except requests.exceptions.Timeout:
                        self.groq_breaker.trip(f"Retry request timeout on {model}", duration=300)
                        break
                    except Exception as retry_err:
                        logger.warning(f"Retry failed for Groq model {model}: {retry_err}")

        # 3. Try OpenAI if explicitly provided
        if self.openai_api_key and len(self.openai_api_key.strip()) > 10 and not self.openai_api_key.startswith("your_"):
            try:
                headers = {
                    "Authorization": f"Bearer {self.openai_api_key.strip()}",
                    "Content-Type": "application/json"
                }
                payload = {
                    "model": self.openai_model,
                    "messages": [
                        {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: You MUST return a single JSON object."},
                        {"role": "user", "content": user_prompt}
                    ],
                    "response_format": {"type": "json_object"},
                    "temperature": temperature,
                    "max_tokens": 1024
                }
                response = requests.post("https://api.openai.com/v1/chat/completions", headers=headers, json=payload, timeout=10)
                if response.status_code == 200:
                    data = response.json()
                    content = data["choices"][0]["message"]["content"].strip()
                    parsed = self._safe_json_parse(content)
                    if parsed:
                        self.last_telemetry = {
                            "used_llm": True,
                            "fallback_used": False,
                            "json_parse_status": "SUCCESS",
                            "provider": "openai",
                            "model": self.openai_model,
                            "latency_ms": round((time.time() - t0) * 1000, 2),
                            "error": None
                        }
                        return parsed
                    # Retry once with strict prompt
                    retry_payload = {
                        "model": self.openai_model,
                        "messages": [
                            {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: Return ONLY valid JSON."},
                            {"role": "user", "content": f"{user_prompt}\n\nReturn ONLY valid JSON."}
                        ],
                        "temperature": 0.0,
                        "max_tokens": 1024
                    }
                    r2 = requests.post("https://api.openai.com/v1/chat/completions", headers=headers, json=retry_payload, timeout=10)
                    if r2.status_code == 200:
                        parsed = self._safe_json_parse(r2.json()["choices"][0]["message"]["content"].strip())
                        if parsed:
                            self.last_telemetry = {
                                "used_llm": True,
                                "fallback_used": False,
                                "json_parse_status": "SUCCESS",
                                "provider": "openai",
                                "model": self.openai_model,
                                "latency_ms": round((time.time() - t0) * 1000, 2),
                                "error": None
                            }
                            return parsed
                        self.last_telemetry["json_parse_status"] = "FAILED"
            except Exception as e:
                logger.error(f"Error querying OpenAI LLM: {e}")

        self.last_telemetry["latency_ms"] = round((time.time() - t0) * 1000, 2)
        return None

    def _get_ollama_models(self) -> list:
        """
        Discovers installed Ollama models from localhost:11434/api/tags,
        strictly prioritizing the configured LOCAL_LLM_MODEL without cycling
        through arbitrary uninstalled model names.
        """
        now = time.time()
        if hasattr(self, "_cached_ollama_models") and (now - getattr(self, "_ollama_models_ts", 0)) < 30:
            return self._cached_ollama_models

        configured = (self.local_llm_model or "llama3.2").strip()
        models = []
        installed = []
        try:
            res = requests.get("http://localhost:11434/api/tags", timeout=1.5)
            if res.status_code == 200:
                data = res.json()
                for m in data.get("models", []):
                    name = m.get("name")
                    if name:
                        installed.append(name)
        except Exception as e:
            logger.debug(f"Could not reach Ollama tags API: {e}")

        # Check if configured model matches an installed tag (exact or base prefix)
        matched_installed = None
        for inst in installed:
            inst_base = inst.split(":")[0]
            conf_base = configured.split(":")[0]
            if inst == configured or inst_base == configured or inst == conf_base or inst_base == conf_base:
                matched_installed = inst
                break

        if matched_installed:
            models.append(matched_installed)
        elif installed:
            logger.info(
                f"Configured LOCAL_LLM_MODEL '{configured}' not in Ollama installed tags {installed}; "
                f"using installed model '{installed[0]}'."
            )
            models.append(installed[0])
        else:
            models.append(configured)

        self._cached_ollama_models = models
        self._ollama_models_ts = now
        return models

    def _query_local_llm(self, system_prompt: str, user_prompt: str, temperature: float) -> Optional[Dict[str, Any]]:
        """Queries local Ollama or LM Studio endpoint with configured model prioritization and clean fallback."""
        is_ollama_alive = self._probe_port(11434)
        is_lmstudio_alive = self._probe_port(1234)

        if not is_ollama_alive and not is_lmstudio_alive:
            logger.info(
                "Local LLM is unavailable: Neither Ollama (port 11434) nor LM Studio (port 1234) is reachable. "
                "Cleanly falling back to cloud LLM (Groq/OpenAI) / rule heuristics."
            )
            return None

        # 1. Try Native Ollama /api/chat with format="json"
        if is_ollama_alive:
            ollama_models = self._get_ollama_models()
            for model in ollama_models:
                try:
                    payload = {
                        "model": model,
                        "messages": [
                            {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: Respond ONLY with a valid JSON object."},
                            {"role": "user", "content": f"{user_prompt}\nReturn JSON."}
                        ],
                        "format": "json",
                        "stream": False,
                        "options": {"temperature": temperature}
                    }
                    res = requests.post("http://localhost:11434/api/chat", json=payload, timeout=20.0)
                    if res.status_code == 200:
                        data = res.json()
                        content = data.get("message", {}).get("content", "").strip()
                        parsed = self._safe_json_parse(content)
                        if parsed:
                            self.local_breaker.record_success()
                            self.last_telemetry = {
                                "used_llm": True,
                                "fallback_used": False,
                                "json_parse_status": "SUCCESS",
                                "provider": "ollama",
                                "model": model,
                                "latency_ms": 0.0,
                                "error": None
                            }
                            logger.info(f"Ollama local LLM ({model}) successfully generated JSON")
                            return parsed
                        # Retry once with strict JSON prompt
                        retry_payload = {
                            "model": model,
                            "messages": [
                                {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: Return ONLY valid JSON."},
                                {"role": "user", "content": f"{user_prompt}\n\nReturn ONLY valid JSON."}
                            ],
                            "format": "json",
                            "stream": False,
                            "options": {"temperature": 0.0}
                        }
                        r2 = requests.post("http://localhost:11434/api/chat", json=retry_payload, timeout=20.0)
                        if r2.status_code == 200:
                            parsed_r2 = self._safe_json_parse(r2.json().get("message", {}).get("content", "").strip())
                            if parsed_r2:
                                self.local_breaker.record_success()
                                self.last_telemetry = {
                                    "used_llm": True,
                                    "fallback_used": False,
                                    "json_parse_status": "SUCCESS",
                                    "provider": "ollama",
                                    "model": model,
                                    "latency_ms": 0.0,
                                    "error": None
                                }
                                logger.info(f"Ollama local LLM ({model}) successfully recovered JSON on retry")
                                return parsed_r2
                            self.last_telemetry["json_parse_status"] = "FAILED"
                    elif res.status_code == 404:
                        logger.warning(f"Ollama local LLM: model '{model}' not found (HTTP 404). Pull it with: ollama pull {model}")
                    else:
                        logger.warning(f"Ollama returned HTTP {res.status_code} for model '{model}': {res.text[:150]}")
                except requests.exceptions.Timeout:
                    logger.warning(f"Local Ollama request timed out after 20.0s on model '{model}'. Tripping circuit breaker.")
                    self.local_breaker.trip(f"Local Ollama timeout on {model}", duration=180)
                    break
                except Exception as e:
                    logger.warning(f"Ollama local query failed for model '{model}': {e}")

        # 2. Try OpenAI compatible endpoint (/v1/chat/completions)
        if not self.local_breaker.is_open:
            endpoints = []
            if is_ollama_alive:
                endpoints.append((f"{self.local_llm_url.rstrip('/')}/chat/completions", self.local_llm_model))
            if is_lmstudio_alive:
                endpoints.append(("http://localhost:1234/v1/chat/completions", self.local_llm_model or "local-model"))
            
            for url, model in endpoints:
                try:
                    payload = {
                        "model": model,
                        "messages": [
                            {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: Output valid JSON only."},
                            {"role": "user", "content": f"{user_prompt}\nRespond strictly with a single JSON object."}
                        ],
                        "temperature": temperature,
                        "stream": False
                    }
                    res = requests.post(url, json=payload, timeout=20.0)
                    if res.status_code == 200:
                        data = res.json()
                        content = data.get("choices", [{}])[0].get("message", {}).get("content", "").strip()
                        parsed = self._safe_json_parse(content)
                        if parsed:
                            self.local_breaker.record_success()
                            self.last_telemetry = {
                                "used_llm": True,
                                "fallback_used": False,
                                "json_parse_status": "SUCCESS",
                                "provider": "local_endpoint",
                                "model": model,
                                "latency_ms": 0.0,
                                "error": None
                            }
                            logger.info(f"Successfully reasoned with Local LLM ({model} via {url})")
                            return parsed
                        # Retry once with strict JSON prompt
                        r2_payload = {
                            "model": model,
                            "messages": [
                                {"role": "system", "content": f"{system_prompt}\n\nIMPORTANT: Return ONLY valid JSON."},
                                {"role": "user", "content": f"{user_prompt}\n\nReturn ONLY valid JSON."}
                            ],
                            "temperature": 0.0,
                            "stream": False
                        }
                        r2 = requests.post(url, json=r2_payload, timeout=20.0)
                        if r2.status_code == 200:
                            parsed_r2 = self._safe_json_parse(r2.json().get("choices", [{}])[0].get("message", {}).get("content", "").strip())
                            if parsed_r2:
                                self.local_breaker.record_success()
                                self.last_telemetry = {
                                    "used_llm": True,
                                    "fallback_used": False,
                                    "json_parse_status": "SUCCESS",
                                    "provider": "local_endpoint",
                                    "model": model,
                                    "latency_ms": 0.0,
                                    "error": None
                                }
                                logger.info(f"Local LLM ({model} via {url}) successfully recovered JSON on retry")
                                return parsed_r2
                            self.last_telemetry["json_parse_status"] = "FAILED"
                    else:
                        logger.warning(f"Local LLM endpoint ({url}) returned HTTP {res.status_code} for model '{model}': {res.text[:150]}")
                except requests.exceptions.Timeout:
                    logger.warning(f"Local LLM endpoint ({url}) timed out after 20.0s for model '{model}'. Tripping circuit breaker.")
                    self.local_breaker.trip(f"Local LLM timeout on {url}", duration=180)
                    break
                except Exception as e:
                    logger.warning(f"Local LLM endpoint ({url}) request failed: {e}")

        logger.info("Local LLM did not return a valid response. Cleanly falling back to cloud LLM / heuristics.")
        return None

    def query_text(self, system_prompt: str, user_prompt: str, temperature: float = 0.3) -> Optional[str]:
        """
        Executes a conversational text prompt prioritizing Local Ollama,
        with seamless cloud fallback.
        """
        # 1. Try Local Ollama
        if self.use_local_llm and not self._local_offline and not self.local_breaker.is_open:
            is_ollama_alive = self._probe_port(11434)
            is_lmstudio_alive = self._probe_port(1234)

            if not is_ollama_alive and not is_lmstudio_alive:
                logger.info(
                    "Local LLM is unavailable: Ollama (port 11434) and LM Studio (port 1234) are offline. "
                    "Falling back to cloud LLM."
                )
            else:
                if is_ollama_alive:
                    ollama_models = self._get_ollama_models()
                    for model in ollama_models:
                        try:
                            payload = {
                                "model": model,
                                "messages": [
                                    {"role": "system", "content": system_prompt},
                                    {"role": "user", "content": user_prompt}
                                ],
                                "stream": False,
                                "options": {"temperature": temperature}
                            }
                            res = requests.post("http://localhost:11434/api/chat", json=payload, timeout=20.0)
                            if res.status_code == 200:
                                data = res.json()
                                text = data.get("message", {}).get("content", "").strip()
                                if text:
                                    self.local_breaker.record_success()
                                    logger.info(f"Ollama local LLM ({model}) answered conversational assistant chat")
                                    return text
                            elif res.status_code == 404:
                                logger.warning(f"Ollama query_text: model '{model}' not found (HTTP 404)")
                            else:
                                logger.warning(f"Ollama query_text returned HTTP {res.status_code} for model '{model}'")
                        except requests.exceptions.Timeout:
                            self.local_breaker.trip(f"Local Ollama timeout in query_text on {model}", duration=180)
                            break
                        except Exception as e:
                            logger.warning(f"Ollama query_text failed for model '{model}': {e}")

                if (is_lmstudio_alive or is_ollama_alive) and not self.local_breaker.is_open:
                    endpoints = []
                    if is_ollama_alive:
                        endpoints.append((f"{self.local_llm_url.rstrip('/')}/chat/completions", self.local_llm_model))
                    if is_lmstudio_alive:
                        endpoints.append(("http://localhost:1234/v1/chat/completions", self.local_llm_model or "local-model"))
                    for url, model in endpoints:
                        try:
                            payload = {
                                "model": model,
                                "messages": [
                                    {"role": "system", "content": system_prompt},
                                    {"role": "user", "content": user_prompt}
                                ],
                                "temperature": temperature,
                                "stream": False
                            }
                            res = requests.post(url, json=payload, timeout=20.0)
                            if res.status_code == 200:
                                data = res.json()
                                text = data.get("choices", [{}])[0].get("message", {}).get("content", "").strip()
                                if text:
                                    self.local_breaker.record_success()
                                    return text
                        except requests.exceptions.Timeout:
                            self.local_breaker.trip(f"Local LLM timeout in query_text on {url}", duration=180)
                            break
                        except Exception as e:
                            logger.warning(f"Local LLM ({url}) query_text failed: {e}")

        # 2. Try Groq Cloud LLM (bypassed if circuit breaker is open)
        if self.groq_api_key and "your_groq" not in self.groq_api_key and not self.groq_breaker.is_open:
            headers = {
                "Authorization": f"Bearer {self.groq_api_key.strip()}",
                "Content-Type": "application/json"
            }
            models_to_try = [m for m in [self.groq_model, self.fallback_model] if m]
            models_to_try = list(dict.fromkeys(models_to_try))
            for model in models_to_try:
                if self.groq_breaker.is_open:
                    break
                payload = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ],
                    "temperature": temperature,
                    "max_tokens": 700
                }
                try:
                    response = requests.post("https://api.groq.com/openai/v1/chat/completions", headers=headers, json=payload, timeout=15.0)
                    if response.status_code == 200:
                        data = response.json()
                        msg = data["choices"][0]["message"]
                        text = (msg.get("content") or "").strip()
                        if text:
                            self.groq_breaker.record_success()
                            return text
                    elif response.status_code == 429:
                        self.groq_breaker.trip("Rate limit in query_text (HTTP 429)", duration=300)
                        break
                    elif response.status_code >= 500:
                        self.groq_breaker.trip(f"Server error in query_text (HTTP {response.status_code})", duration=180)
                        break
                except requests.exceptions.Timeout:
                    self.groq_breaker.trip(f"Timeout in query_text on {model}", duration=300)
                    break
                except Exception as e:
                    self.groq_breaker.trip(f"Connection error in query_text on {model}: {e}", duration=240)
                    break

        return None

    def _probe_port(self, port: int) -> bool:
        """Non-blocking socket check for local server availability."""
        import socket
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.15)
                return s.connect_ex(("127.0.0.1", port)) == 0
        except Exception:
            return False

    def _extract_json_block(self, content: str) -> Optional[str]:
        """
        Extracts JSON substring safely from LLM output:
        - Strips markdown code blocks (```json ... ``` or ``` ... ```) from any position
        - Finds the outermost { ... }
        - Cleans trailing commas and common formatting artifacts
        """
        if not content:
            return None
        content = content.strip()

        # 1. Strip markdown code fences if present anywhere in text
        fence_match = re.search(r'```(?:json)?\s*([\s\S]*?)\s*```', content, re.IGNORECASE)
        if fence_match:
            candidate = fence_match.group(1).strip()
            if "{" in candidate and "}" in candidate:
                content = candidate
        elif content.startswith("```"):
            lines = content.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].startswith("```"):
                lines = lines[:-1]
            content = "\n".join(lines).strip()

        # 2. Search for outermost JSON braces if wrapped with conversational prose
        start = content.find("{")
        end = content.rfind("}")
        if start != -1 and end != -1 and end > start:
            content = content[start:end + 1]

        # 3. Clean trailing commas right before closing braces or brackets (common LLM JSON flaw)
        content = re.sub(r',\s*([\]}])', r'\1', content)

        return content

    def _safe_json_parse(self, content: str) -> Optional[Dict[str, Any]]:
        """Parses JSON safely using strengthened extraction and sanitization."""
        clean_json = self._extract_json_block(content)
        if not clean_json:
            return None
        try:
            return json.loads(clean_json)
        except Exception:
            try:
                # Replace unescaped control characters inside strings
                sanitized = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', ' ', clean_json)
                return json.loads(sanitized)
            except Exception:
                return None

llm_client = LLMClient()
