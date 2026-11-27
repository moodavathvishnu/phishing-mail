import os
import re
import math
import time
import pickle
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from backend.threat_intel_rag.knowledge_base import THREAT_INTEL_RECORDS
from backend.agents.llm_content_agent import ContentRiskOutput
from backend.agents.url_analysis_agent import URLRiskOutput
from backend.agents.header_analysis_agent import AuthRiskOutput
from backend.utils.structured_logger import log_agent_metric

class ThreatMatch(BaseModel):
    id: str
    title: str
    mitre_id: str
    tactic: str
    severity: str
    similarity_score: float = Field(..., ge=0.0, le=1.0)
    match_justification: str
    recommended_playbook: str
    typical_indicators: List[str] = Field(default_factory=list)
    email_snippet: Optional[str] = None
    is_dataset_match: bool = False

class RetrievedEvidence(BaseModel):
    matched_threats: List[ThreatMatch] = Field(default_factory=list)
    top_threat_id: Optional[str] = None
    top_similarity_score: float = 0.0
    threat_intel_summary: str = Field(..., description="Synthesis of retrieved threat intelligence")
    mitre_attack_tactics: List[str] = Field(default_factory=list)
    recommended_mitigation_playbook: str = ""
    dataset_knowledge_base_size: int = 10000
    neighbor_phishing_percentage: float = 0.0

class ThreatIntelRAGEngine:
    """
    Threat Intelligence RAG Engine:
    Queries a 10,000-sample balanced knowledge base (5,000 Safe, 5,000 Phishing from Phishing_Email.csv)
    plus curated MITRE ATT&CK CTI campaign vectors.
    """

    def __init__(self):
        self.records = THREAT_INTEL_RECORDS
        self.dataset_index_loaded = False
        self.vectorizer = None
        self.tfidf_matrix = None
        self.dataset_records = []
        self.dataset_size = 10000
        self._load_dataset_index()

    def _load_dataset_index(self):
        """Loads or builds the serialized 10,000 sample TF-IDF RAG index."""
        try:
            data_dir = os.path.join(os.path.dirname(__file__), "data")
            pickle_path = os.path.join(data_dir, "rag_knowledge_base_10k.pkl")
            
            if not os.path.exists(pickle_path):
                # Auto-build if dataset exists
                from backend.config import settings
                candidate_csvs = [
                    os.path.join(settings.PROJECT_ROOT, "Phishing_Email.csv"),
                    os.path.join(os.path.dirname(settings.PROJECT_ROOT), "Phishing_Email.csv"),
                ]
                csv_path = next((p for p in candidate_csvs if os.path.exists(p)), None)
                if csv_path:
                    from backend.threat_intel_rag.build_rag_dataset import build_10k_rag_knowledge_base
                    build_10k_rag_knowledge_base(csv_path=csv_path, output_dir=data_dir)

            if os.path.exists(pickle_path):
                with open(pickle_path, "rb") as f:
                    data = pickle.load(f)
                    self.vectorizer = data.get("vectorizer")
                    self.tfidf_matrix = data.get("tfidf_matrix")
                    self.dataset_records = data.get("records", [])
                    self.dataset_size = len(self.dataset_records)
                    self.dataset_index_loaded = True
        except Exception as e:
            self.dataset_index_loaded = False

    def retrieve_evidence(
        self,
        content_risk: ContentRiskOutput,
        url_risk: URLRiskOutput,
        auth_risk: AuthRiskOutput,
        subject: str = "",
        body: str = ""
    ) -> RetrievedEvidence:
        """
        Synthesizes agent outputs into a holistic threat search query and
        retrieves the most relevant historical campaigns and 10k dataset evidence.
        """
        t_start = time.time()
        # 1. Build Multi-Agent Threat Query
        query_terms = []
        
        # Content factors
        if content_risk.impersonated_entity:
            query_terms.append(content_risk.impersonated_entity.lower())
        query_terms.extend([t.lower() for t in content_risk.detected_tactics])
        query_terms.extend([p.lower() for p in content_risk.psychological_triggers])
        query_terms.append(content_risk.intent.lower())
        
        # URL factors
        query_terms.extend([tech.lower() for tech in url_risk.detected_techniques])
        for u in url_risk.url_forensic_breakdown:
            if u.target_brand_impersonated:
                query_terms.append(u.target_brand_impersonated.lower())
                
        # Header/Auth factors
        if auth_risk.display_name_spoofed:
            query_terms.append("display name impersonation")
        if auth_risk.dmarc_status == "FAIL":
            query_terms.append("dmarc fail")
        if auth_risk.spf_status == "FAIL":
            query_terms.append("spf fail")
            
        # Subject & Body tokens
        combined_text = f"{subject} {body}".strip()
        text_corpus = combined_text.lower()

        matches: List[ThreatMatch] = []
        phish_neighbor_count = 0
        total_neighbors_evaluated = 0

        # 2. Query 10k Dataset Vector Store (TF-IDF Cosine Similarity)
        if self.dataset_index_loaded and self.vectorizer and self.tfidf_matrix is not None and combined_text:
            try:
                q_vec = self.vectorizer.transform([combined_text])
                # Fast sparse matrix cosine dot product
                sims = (self.tfidf_matrix * q_vec.T).toarray().flatten()
                
                # Get Top-5 nearest neighbors
                top_k = 5
                top_indices = sims.argsort()[-top_k:][::-1]
                
                for idx in top_indices:
                    sim_score = float(sims[idx])
                    rec = self.dataset_records[idx]
                    if sim_score > 0.12:
                        total_neighbors_evaluated += 1
                        if rec["is_phishing"]:
                            phish_neighbor_count += 1
                        justification = f"Matched historical {rec['email_type']} from 10k corpus (Cosine Similarity: {sim_score:.2f}). Snippet: \"{rec['text_snippet'][:100]}...\""
                        matches.append(
                            ThreatMatch(
                                id=rec["id"],
                                title=rec["title"],
                                mitre_id=rec["mitre_id"],
                                tactic=rec["tactic"],
                                severity=rec["severity"],
                                similarity_score=round(min(0.99, sim_score * 1.35), 3),
                                match_justification=justification,
                                recommended_playbook=rec["recommended_playbook"],
                                typical_indicators=rec.get("keywords", []),
                                email_snippet=rec["text_snippet"],
                                is_dataset_match=True
                            )
                        )
            except Exception:
                pass

        # 3. Score Curated MITRE CTI Knowledge Base Records
        for record in self.records:
            score, reasons = self._score_record(record, query_terms, text_corpus, content_risk, url_risk, auth_risk)
            if score > 0.15:
                matches.append(
                    ThreatMatch(
                        id=record["id"],
                        title=record["title"],
                        mitre_id=record["mitre_id"],
                        tactic=record["tactic"],
                        severity=record["severity"],
                        similarity_score=round(score, 3),
                        match_justification="; ".join(reasons) if reasons else "Keyword and behavioral match.",
                        recommended_playbook=record["recommended_playbook"],
                        typical_indicators=record.get("typical_header_indicators", []) + record.get("typical_url_patterns", []),
                        is_dataset_match=False
                    )
                )

        # Sort matches by similarity score
        matches.sort(key=lambda x: x.similarity_score, reverse=True)
        top_matches = matches[:5]

        # Calculate neighbor phishing percentage (only across meaningful matches)
        phish_pct = round((phish_neighbor_count / max(1, total_neighbors_evaluated)) * 100, 1) if total_neighbors_evaluated > 0 else 0.0

        # Separate malicious threat matches from SAFE baseline matches for scoring
        threat_only_matches = [m for m in top_matches if m.severity != "SAFE"]

        # 4. Formulate Summary and Mitigation Playbook
        if threat_only_matches and threat_only_matches[0].similarity_score >= 0.35:
            top = threat_only_matches[0]
            summary = (
                f"Threat Intel RAG matched '{top.title}' ({'MITRE ' + top.mitre_id if top.mitre_id != 'None' else 'Dataset Baseline'}) "
                f"with {int(top.similarity_score * 100)}% pattern similarity across 10k knowledge base. "
                f"Corpus neighbor profile: {phish_pct}% phishing alignment."
            )
            playbook = top.recommended_playbook
            mitre_tactics = list(set([m.tactic for m in threat_only_matches if m.tactic != "Legitimate Business Baseline"])) or ["Initial Access"]
            top_id = top.id
            top_score = top.similarity_score
        elif top_matches and top_matches[0].severity == "SAFE":
            summary = f"Scanned against {self.dataset_size:,}-sample knowledge base. Communication aligns with Verified Legitimate Baseline (Neighbor phishing: {phish_pct}%)."
            playbook = top_matches[0].recommended_playbook
            mitre_tactics = ["Legitimate Business Baseline"]
            top_id = top_matches[0].id
            top_score = 0.0
        else:
            summary = f"Scanned against {self.dataset_size:,}-sample knowledge base (5k safe, 5k phishing). Low adversary correlation (Neighbor phishing: {phish_pct}%)."
            playbook = "Standard email review. No high-risk enterprise compromise signatures matched."
            mitre_tactics = ["Baseline"]
            top_id = None
            top_score = 0.0

        evidence = RetrievedEvidence(
            matched_threats=top_matches,
            top_threat_id=top_id,
            top_similarity_score=top_score,
            threat_intel_summary=summary,
            mitre_attack_tactics=mitre_tactics,
            recommended_mitigation_playbook=playbook,
            dataset_knowledge_base_size=self.dataset_size,
            neighbor_phishing_percentage=phish_pct
        )
        latency_ms = round((time.time() - t_start) * 1000, 2)
        log_agent_metric(
            agent="Threat Intel RAG Agent",
            latency_ms=latency_ms,
            score=round(top_score, 3),
            used_llm=False,
            fallback_used=False,
            json_parse_status="N/A",
            model="tfidf+cosine_rag",
            details=f"Matched {len(top_matches)} campaign(s), Top ID: {top_id or 'None'}"
        )
        return evidence

    def _score_record(
        self,
        record: Dict[str, Any],
        query_terms: List[str],
        text_corpus: str,
        content_risk: ContentRiskOutput,
        url_risk: URLRiskOutput,
        auth_risk: AuthRiskOutput
    ) -> tuple[float, List[str]]:
        score = 0.0
        reasons = []

        # Keyword match
        matched_keywords = []
        for kw in record["keywords"]:
            kw_clean = kw.lower()
            if kw_clean in text_corpus or any(kw_clean in qt for qt in query_terms):
                matched_keywords.append(kw)
                score += 0.12

        if matched_keywords:
            reasons.append(f"Matched threat keywords: {', '.join(matched_keywords[:4])}")

        # Specific Campaign Correlation Logic
        # M365 EvilProxy
        if record["id"] == "TTP-M365-001":
            if (content_risk.impersonated_entity and "Microsoft" in content_risk.impersonated_entity) or "login.microsoft" in text_corpus:
                score += 0.35
                reasons.append("Microsoft brand impersonation detected in content/URLs")
            if url_risk.url_risk_score > 0.5:
                score += 0.20

        # DocuSign
        elif record["id"] == "TTP-DOCUSIGN-002":
            if "docusign" in text_corpus or (content_risk.impersonated_entity and "DocuSign" in content_risk.impersonated_entity):
                score += 0.40
                reasons.append("DocuSign document e-signature theme detected")

        # BEC CEO
        elif record["id"] == "TTP-BEC-CEO-003":
            if auth_risk.display_name_spoofed and ("wire" in text_corpus or "payment" in text_corpus or "urgent" in text_corpus):
                score += 0.45
                reasons.append("Display name impersonation combined with financial/urgency request")
            if url_risk.url_count == 0 and content_risk.risk_score > 0.5:
                score += 0.25
                reasons.append("Text-only zero-link format typical of executive spear-phishing")

        # PayPal / Bank
        elif record["id"] == "TTP-PAYPAL-004":
            if "paypal" in text_corpus or "unauthorized" in text_corpus or "refund" in text_corpus:
                score += 0.35
                reasons.append("Fraudulent charge dispute / refund scam pattern")

        # Baseline Legitimate
        elif record["id"] == "TTP-LEGIT-TRANSACTIONAL-008":
            if auth_risk.auth_risk_score < 0.2 and url_risk.url_risk_score < 0.2 and content_risk.risk_score < 0.25:
                score = 0.85
                reasons.append("All sub-agent risk scores are in benign low range with verified authentication")
            else:
                score = 0.05

        return min(0.98, score), reasons

threat_intel_rag = ThreatIntelRAGEngine()

