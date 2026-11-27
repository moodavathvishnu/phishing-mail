# Phishing Defense 2.0: Agentic Multi-Agent Security Layer

A next-generation enterprise cybersecurity pipeline replacing classical single-model classifiers with an **Autonomous Multi-Agent Orchestration Architecture**.

---

## 🏛️ Architecture Overview

```
                      EMAIL
                        ↓
              AGENTIC ORCHESTRATOR
                        ↓
       ┌────────────────┼────────────────┐
       ↓                ↓                ↓
   LLM Agent        URL Analysis      Header Analysis
       ↓                ↓                ↓
  Content Risk       URL Risk         Auth Risk
       │                │                │
       └────────────────┼────────────────┘
                        ↓
                 THREAT INTEL RAG
                        ↓
                  Retrieved Evidence
                        ↓
                  EVIDENCE FUSION
                        ↓
                RULE + LLM DECISION
                        ↓
          ┌─────────────┼─────────────┐
          ↓             ↓             ↓
        SAFE       SUSPICIOUS      PHISHING
```

---

## ⚡ Key Subsystems

### 1. Agentic Orchestrator
- Dispatches parsed email payload concurrently to **3 specialized sub-agents** via async thread pooling.
- Tracks real-time execution telemetry, agent latency, and forensic trace history.

### 2. Tri-Agent Analysis Layer
- **LLM Content Agent (`Content Risk`)**: Evaluates psychological urgency, social engineering pretexts, credential harvesting cues, executive impersonation, and linguistic anomalies using Groq LLM inference (`openai/gpt-oss-120b`).
- **URL Analysis Agent (`URL Risk`)**: Performs deep forensic analysis detecting Unicode Homoglyphs / IDN Punycode, Typosquatting against 150+ high-value brands (Levenshtein distance & brand token extraction), abused TLDs, URL shorteners, raw IP hosts, and subdomain deception.
- **Header Analysis Agent (`Auth Risk`)**: Validates RFC 5322 compliance, SPF / DKIM / DMARC verification results, Return-Path vs Header-From domain alignment, Display Name spoofing, and MTA relay routing hops.

### 3. Threat Intel RAG (Retrieval-Augmented Generation)
- Curated vector knowledge base indexing active **MITRE ATT&CK T1566 techniques** (T1566.001 Spearphishing Attachment, T1566.002 Spearphishing Link, BEC Executive Wire Fraud, EvilProxy reverse-proxy MFA bypass, DocuSign lures, Quishing).
- Synthesizes findings across Content, URL, and Auth agents into a semantic threat query to retrieve high-similarity threat profiles and tactical mitigation playbooks.

### 4. Evidence Fusion Engine
- Dynamically computes adaptive weights based on threat evidence (e.g. shifts weights automatically for text-only BEC spear-phishing vs link-heavy credential attacks).
- Performs cross-agent corroboration and contradiction checks to generate a fused composite threat score (0-100).

### 5. Rule + LLM Decision Engine
- **Deterministic Gatekeeper Rules**: Evaluates strict cybersecurity policies (DMARC fail with credential request, internationalized homoglyph abuse, direct IPv4 link) to enforce deterministic verdicts.
- **LLM Decision Agent**: Synthesizes the entire fused dossier to deliver the final verdict (**`SAFE`**, **`SUSPICIOUS`**, or **`PHISHING`**), confidence score, executive threat briefing, and actionable SOC incident response playbooks.

---

## 🚀 Quickstart Guide

### 1. Requirements
- Python 3.10+
- Node.js 18+

### 2. Launching the Application
Run the one-click launcher from the `phising 2` directory:

```bash
python run_app.py
```

- **Frontend Security SOC UI**: [http://localhost:3000](http://localhost:3000)
- **Backend FastAPI Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)

### 3. Running Automated Tests
```bash
python tests/test_full_pipeline.py
```

---

## 📁 Directory Structure

```
phising 2/
├── backend/
│   ├── agents/
│   │   ├── llm_content_agent.py      # LLM Agent -> Content Risk
│   │   ├── url_analysis_agent.py     # URL Analysis -> URL Risk
│   │   └── header_analysis_agent.py  # Header Analysis -> Auth Risk
│   ├── threat_intel_rag/
│   │   ├── knowledge_base.py         # MITRE ATT&CK TTP Knowledge Base
│   │   └── rag_engine.py             # Threat Intel RAG Engine
│   ├── fusion/
│   │   └── evidence_fusion.py        # Multi-factor dynamic evidence fusion
│   ├── decision/
│   │   ├── rule_engine.py            # Hard policy deterministic rules
│   │   └── decision_engine.py        # Rule + LLM Decision Engine
│   ├── orchestrator/
│   │   └── agent_orchestrator.py     # Master agentic orchestrator
│   ├── api/                          # FastAPI route controllers
│   ├── database/                     # SQLAlchemy SQLite persistence
│   ├── utils/                        # LLM client & email parsers
│   └── main.py                       # FastAPI application entry
├── frontend/                         # Modern React + TypeScript + Tailwind UI
├── tests/                            # Comprehensive integration test suite
├── run_app.py                        # Single-command launcher
└── .env                              # Environment configuration
```
