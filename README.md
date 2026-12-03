# Phishing Defense: 10-Stage Neural-Agentic Security Layer

An enterprise email security platform combining a **10-Stage Neural-Agentic Pipeline** (BERT + Multi-Head Attention + BiGRU + Agentic Graph + MCP + 10k-Sample Threat Intel RAG + Deterministic Rule Gatekeeper + LLM Decision Officer) with Gmail OAuth integration and a React SOC dashboard.

---

## Architecture Overview

```
                                 EMAIL INPUT
                                      │
  [1] Email Feature Extraction ───────┴──> Lexical, Structural, Auth & URL Features
  [2] BERT Contextual Encoder ───────────> 768-dim Token & Sentence Representations
  [3] Multi-Head Self-Attention (8 Heads)> Critical Focus Tokens & Pair Correlations
  [4] BiGRU Recurrent Layer ─────────────> Sequential Escalation Velocity
  [5] Unified Feature Representation ────> 6-Dim Threat Vector & Routing Triggers
  [6] Agentic Graph State Router ────────> Dynamic Investigation Path Selection
                                      │
  [7] Parallel Multi-Agent Layer ─────┼──> LLM Content Agent (Content Risk)
                                      ├──> URL Analysis & Deep Crawler (URL Risk)
                                      └──> Header Auth Agent (Auth Risk)
                                      │
  [8] MCP + Threat Intel RAG ────────────> External Tool Telemetry + 10k TF-IDF RAG
  [9] Evidence Correlation Matrix ───────> Cross-Agent Corroboration & MITRE TTPs
 [10] Rule Gatekeeper + LLM Decision ────> SAFE | SUSPICIOUS | PHISHING
```

---

## Key Subsystems

### 1. 10-Stage Neural-Agentic Orchestrator (`backend/orchestrator/agent_orchestrator.py`)
- Executes Stages 1–10 with per-stage latency tracing and structured agent telemetry (`GET /api/v1/orchestrator/metrics`).
- Dispatches the Tri-Agent Investigation Layer concurrently via thread pooling.
- Compacts persisted pipeline payloads via `backend/utils/payload_compactor.py` before saving to SQLite to keep database storage and memory usage bounded.

### 2. Multi-Agent Investigation Layer (`backend/agents/`)
- **LLM Content Agent (`llm_content_agent.py`)**: Evaluates social engineering, psychological coercion, credential harvesting, and brand impersonation using few-shot prompting and exact verbatim phrase quoting. Combines LLM inference with `BERTSemanticModel` contextual scoring.
- **URL Analysis Agent & Deep Crawler (`url_analysis_agent.py`, `deep_url_crawler.py`)**:
  - Detects raw IPv4 hosts, IDN Punycode / Cyrillic-Greek homoglyphs, URL shorteners, abused TLDs, userinfo `@` deception, and typosquatting/brand squatting across 45+ enterprise, banking, crypto, and logistics brands.
  - Queries ICANN **RDAP** (`https://rdap.org/domain/...`) with caching for domain age and newly registered domain detection (`< 30` days).
  - Tracks full multi-hop HTTP redirect chains, cross-domain hops, shortener concealment, open-redirect abuse, and in-site DOM credential forms.
- **Header Analysis Agent (`header_analysis_agent.py`)**: Validates RFC 5322 headers, SPF / DKIM / DMARC results, Return-Path vs. From alignment, Display-Name spoofing, Reply-To mismatches, and MTA relay hops.

### 3. Threat Intel RAG & MCP Layer (`backend/threat_intel_rag/`, `backend/pipeline/mcp_rag_engine.py`)
- **10,000-Sample Balanced RAG Index (`rag_knowledge_base_10k.pkl`)**: TF-IDF cosine similarity retrieval over 5,000 safe and 5,000 phishing samples plus curated **MITRE ATT&CK T1566** campaign profiles.
- **MCP Tool Telemetry**: Standardizes domain reputation, URL sandboxing, DNS verification, and threat-feed lookups.

### 4. Deterministic Rule Gatekeeper + LLM Decision Engine (`backend/decision/`, `backend/pipeline/decision_engine.py`)
- **High-Precision Hard Override Rules (`rule_engine.py`)**:
  - Display-Name vs. From-domain mismatch + credential keywords -> `PHISHING`
  - Homoglyph / Punycode + brand token -> `PHISHING`
  - DMARC fail + credential verification / wire transfer language -> `PHISHING`
  - Reply-To domain mismatch + financial language -> `SUSPICIOUS` / `PHISHING`
- **LLM Decision Officer**: Synthesizes the 10-stage dossier into `SAFE`, `SUSPICIOUS`, or `PHISHING` with plain-English explanations (`what_happened`, `why_risky`, `what_to_do`), threat indicators, and SOC remediation playbooks.
- **Resilient LLM Client (`backend/utils/llm_client.py`)**: Prioritizes Local LLM (Ollama / LM Studio) when enabled, falls back to Groq (`GROQ_MODEL`, `FALLBACK_MODEL`) and OpenAI, enforces circuit-breaker cooldowns on rate limits/timeouts, and recovers cleanly to deterministic heuristics when offline.

---

## Quickstart Guide

### 1. Prerequisites
- Python 3.10+
- Node.js 18+
- Optional: [Ollama](https://ollama.com/) (for local LLM inference) or a Groq / OpenAI API key

### 2. Installation
```bash
# Install backend dependencies
pip install -r requirements.txt

# Install frontend dependencies
cd frontend
npm install
cd ..
```

### 3. Configuration
Copy `.env.example` to `.env` and configure your keys/models as needed:
```env
GROQ_API_KEY=your_groq_api_key_here
GROQ_MODEL=openai/gpt-oss-120b
USE_LOCAL_LLM=true
LOCAL_LLM_URL=http://localhost:11434/v1
LOCAL_LLM_MODEL=llama3.2
```
For Gmail Inbox Sync, also set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI` in `.env`.

### 4. Launching the Application
Run the single-command launcher from `phising 2/`:
```bash
python run_app.py
```
- **Frontend Security SOC UI**: [http://localhost:3000](http://localhost:3000)
- **Backend FastAPI Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)

Or run with Docker:
```bash
docker-compose up --build
```

### 5. Running Tests
```bash
pytest tests/
```

---

## Directory Structure

```text
phising 2/
├── backend/
│   ├── agents/                 # Content, URL, Header, and Deep Threat Evaluator agents
│   ├── api/                    # FastAPI routes (orchestrator, emails, auth, dashboard, history)
│   ├── auth/                   # Google OAuth 2.0, JWT sessions, Fernet token encryption
│   ├── database/               # SQLAlchemy models & SQLite persistence (agentic_phishing.db)
│   ├── decision/               # Deterministic Rule Engine & LLM Decision Engine
│   ├── fusion/                 # Adaptive multi-agent Evidence Fusion
│   ├── models/                 # BERT semantic model & TF-IDF calibrator
│   ├── orchestrator/           # 10-stage Master Agentic Orchestrator
│   ├── pipeline/               # Stages 1-10 (Features, BERT, Attention, BiGRU, Graph, MCP+RAG, Decision)
│   ├── services/               # Gmail OAuth sync & background inbox scanning
│   ├── threat_intel_rag/       # MITRE ATT&CK knowledge base & 10k TF-IDF RAG engine
│   ├── utils/                  # LLM client, email parser, deep URL crawler, payload compactor, logger
│   ├── config.py               # Pydantic settings & environment configuration
│   └── main.py                 # FastAPI application entry point
├── frontend/                   # React + TypeScript + Vite + Tailwind CSS SOC UI
├── tests/                      # Integration & OAuth test suite
├── Dockerfile                  # Container image definition
├── docker-compose.yml          # Multi-service container orchestration
├── requirements.txt            # Python backend dependencies
├── run_app.py                  # Single-command dev launcher (FastAPI + Vite)
└── .env.example                # Environment variable template
```
