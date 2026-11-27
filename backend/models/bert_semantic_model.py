import re
import math
from typing import Dict, List
from pydantic import BaseModel, Field

from backend.models.neural_runtime import neural_runtime


class BERTSemanticResult(BaseModel):
    bert_semantic_score: float = Field(..., ge=0.0, le=1.0, description="Trained Neural Contextual Phishing Probability")
    bert_confidence: float = Field(..., ge=0.0, le=1.0)
    semantic_intent: str
    urgency_intensity: float
    credential_lure_intensity: float
    impersonation_intensity: float
    extracted_triggers: List[str] = Field(default_factory=list)
    top_attention_tokens: List[str] = Field(default_factory=list)
    model_version: str = "Trained-Neural-Attention-BiGRU-v3"


class BERTSemanticModel:
    """
    Contextual Semantic NLP Engine:
    Combines the trained PyTorch Neural-Attention-BiGRU + calibrated TF-IDF model
    with fine-grained psychological, credential, financial, and pretext sub-dimension scoring.
    """

    def __init__(self):
        self._init_semantic_knowledge()

    def _init_semantic_knowledge(self):
        self.urgency_tokens = {
            "urgent": 0.85, "immediately": 0.88, "24 hours": 0.90, "48 hours": 0.75,
            "suspended": 0.92, "terminated": 0.94, "locked": 0.89, "freeze": 0.87,
            "action required": 0.91, "critical alert": 0.86, "unauthorized": 0.88,
            "expires": 0.80, "deadline": 0.78, "promptly": 0.72, "confidential": 0.75,
        }
        self.credential_tokens = {
            "verify": 0.65, "password": 0.85, "credentials": 0.92, "login": 0.70,
            "sign in": 0.72, "authentication": 0.75, "2fa": 0.65, "security code": 0.75,
            "reset": 0.70, "confirm account": 0.89, "validate identity": 0.91,
            "update payment": 0.89, "billing details": 0.85, "reactivate": 0.87,
        }
        self.financial_tokens = {
            "wire transfer": 0.92, "invoice overdue": 0.88, "direct deposit": 0.86,
            "payroll update": 0.90, "remittance": 0.85, "bitcoin": 0.91, "crypto": 0.89,
            "usdt": 0.92, "gift card": 0.93, "beneficiary": 0.87, "routing number": 0.90,
            "wire": 0.75, "acquisition": 0.65,
        }
        self.impersonation_tokens = {
            "it helpdesk": 0.88, "system administrator": 0.90, "it security team": 0.91,
            "microsoft 365": 0.70, "office 365": 0.70, "docusign": 0.70, "paypal": 0.70,
            "bank support": 0.89, "human resources": 0.75, "ceo": 0.75,
        }
        self.legitimate_tokens = {
            "unsubscribe": -0.35, "preferences": -0.30, "privacy policy": -0.28,
            "all rights reserved": -0.25, "order confirmation": -0.25, "tracking number": -0.25,
            "view in browser": -0.25, "terms of service": -0.25, "newsletter": -0.30,
            "congratulations": -0.25, "congrats": -0.25, "welcome to": -0.25,
            "hackathon": -0.30, "certificate": -0.25, "registration successful": -0.30,
            "thank you for attending": -0.30, "community": -0.20, "course completion": -0.28,
        }

    def evaluate_semantic_risk(self, subject: str, body: str, sender: str = "") -> BERTSemanticResult:
        """
        Executes calibrated neural + lexical semantic analysis across email text.
        """
        full_text = f"{subject} {subject} {body}".lower()

        urgency_score, urgency_hits = self._score_token_cluster(full_text, self.urgency_tokens)
        cred_score, cred_hits = self._score_token_cluster(full_text, self.credential_tokens)
        fin_score, fin_hits = self._score_token_cluster(full_text, self.financial_tokens)
        imp_score, imp_hits = self._score_token_cluster(full_text, self.impersonation_tokens)
        legit_mitigation, _ = self._score_token_cluster(full_text, self.legitimate_tokens)

        interaction_boost = 0.0
        if urgency_score > 0.4 and cred_score > 0.4:
            interaction_boost += 0.25
        if imp_score > 0.4 and (cred_score > 0.3 or fin_score > 0.3):
            interaction_boost += 0.25
        if fin_score > 0.4 and urgency_score > 0.3:
            interaction_boost += 0.25

        raw_threat = (
            (urgency_score * 0.28)
            + (cred_score * 0.32)
            + (fin_score * 0.24)
            + (imp_score * 0.16)
            + interaction_boost
        )
        if cred_score < 0.3 and fin_score < 0.3 and interaction_boost == 0.0:
            raw_threat = max(0.02, raw_threat + legit_mitigation)

        lexical_score = 1.0 / (1.0 + math.exp(-6.0 * (raw_threat - 0.35)))
        if raw_threat < 0.12:
            lexical_score = raw_threat * 0.25

        # Query trained Neural + TF-IDF model (lazy import avoids circular init with backend.pipeline)
        from backend.pipeline.email_features import email_feature_extractor
        feats = email_feature_extractor.extract(subject=subject, body_plain=body, sender=sender)
        model_res = neural_runtime.predict_stage5(
            text=f"{subject} {body}",
            raw_feature_vector=feats.raw_feature_vector,
            tokens=feats.tokens,
        )
        if model_res["model_loaded"]:
            calibrated_score = (0.65 * model_res["blended_prob"]) + (0.35 * lexical_score)
        else:
            calibrated_score = lexical_score

        calibrated_score = float(max(0.01, min(0.99, calibrated_score)))

        triggers = []
        if urgency_hits:
            triggers.append(f"Urgency ({', '.join(urgency_hits[:3])})")
        if cred_hits:
            triggers.append(f"Credential Lure ({', '.join(cred_hits[:3])})")
        if fin_hits:
            triggers.append(f"Financial Request ({', '.join(fin_hits[:3])})")
        if imp_hits:
            triggers.append(f"Pretexting ({', '.join(imp_hits[:2])})")

        all_hits = urgency_hits + cred_hits + fin_hits + imp_hits
        top_tokens = list(dict.fromkeys(all_hits))[:6]

        if cred_score >= 0.5:
            intent = "Credential Harvesting Intent"
        elif fin_score >= 0.5:
            intent = "Financial Fraud / BEC Intent"
        elif imp_score >= 0.5:
            intent = "Brand Pretexting / Impersonation Intent"
        elif urgency_score >= 0.5:
            intent = "Coercive Social Engineering"
        elif calibrated_score < 0.30:
            intent = "Legitimate Transactional / Informational Communication"
        else:
            intent = "Elevated Anomaly / Requires Verification"

        confidence = round(min(0.98, 0.70 + (abs(calibrated_score - 0.5) * 0.56)), 2)

        return BERTSemanticResult(
            bert_semantic_score=round(calibrated_score, 3),
            bert_confidence=confidence,
            semantic_intent=intent,
            urgency_intensity=round(urgency_score, 2),
            credential_lure_intensity=round(cred_score, 2),
            impersonation_intensity=round(imp_score, 2),
            extracted_triggers=triggers,
            top_attention_tokens=top_tokens,
            model_version="Trained-Neural-Attention-BiGRU-v3",
        )

    def _score_token_cluster(self, text: str, cluster: Dict[str, float]) -> tuple[float, List[str]]:
        matches = []
        total_weight = 0.0
        for token, weight in cluster.items():
            if re.search(r"\b" + re.escape(token) + r"\b", text):
                matches.append(token)
                total_weight += weight
        normalized = min(1.0, total_weight) if matches else 0.0
        return normalized, matches


bert_semantic_model = BERTSemanticModel()
