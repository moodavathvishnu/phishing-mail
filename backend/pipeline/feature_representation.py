import numpy as np
from typing import List, Dict
from pydantic import BaseModel, Field

from backend.models.neural_runtime import neural_runtime
from backend.pipeline.email_features import ExtractedEmailFeatures
from backend.pipeline.bert_encoder import BERTEncodedOutput
from backend.pipeline.multi_head_attention import MultiHeadAttentionOutput
from backend.pipeline.bigru_layer import BiGRUOutput


class ThreatVectorDimensions(BaseModel):
    semantic_urgency_intensity: float = Field(..., ge=0.0, le=1.0)
    brand_impersonation_dissonance: float = Field(..., ge=0.0, le=1.0)
    coercive_sentiment_gradient: float = Field(..., ge=0.0, le=1.0)
    deceptive_url_entropy: float = Field(..., ge=0.0, le=1.0)
    auth_cryptographic_defect: float = Field(..., ge=0.0, le=1.0)
    temporal_escalation_velocity: float = Field(..., ge=0.0, le=1.0)


class AgentRoutingTriggers(BaseModel):
    trigger_content_agent: bool
    trigger_url_agent: bool
    trigger_auth_agent: bool
    trigger_threat_intel_rag: bool
    priority_investigation_mode: str  # URL_HEAVY, AUTH_SPOOF, PSYCHOLOGICAL_COERCION, BALANCED


class UnifiedFeatureRepresentation(BaseModel):
    neural_composite_risk_score: float = Field(..., ge=0.0, le=100.0)
    confidence_estimate: float = Field(..., ge=0.0, le=100.0)
    threat_dimensions: ThreatVectorDimensions
    routing_triggers: AgentRoutingTriggers
    top_attended_tokens: List[str]
    unified_embedding_vector: List[float] = Field(..., description="128-dim normalized dense neural-semantic threat vector")
    subsystem_activations: Dict[str, float]
    representation_summary: str


class FeatureRepresentationSynthesizer:
    """
    Stage 5: Unified Feature Representation Synthesizer.
    Runs the trained NeuralPhishingNet classification head + calibrated TF-IDF model,
    synthesizes 6 interpretable threat dimensions, and emits Agentic Graph routing triggers.
    """

    def synthesize(
        self,
        features: ExtractedEmailFeatures,
        bert_out: BERTEncodedOutput,
        attn_out: MultiHeadAttentionOutput,
        bigru_out: BiGRUOutput
    ) -> UnifiedFeatureRepresentation:
        # 1. Run Trained Neural Classifier + TF-IDF Calibrator
        full_text = f"{features.body_plain or ''} {' '.join(features.tokens)}".strip()
        model_preds = neural_runtime.predict_stage5(
            text=full_text,
            raw_feature_vector=features.raw_feature_vector,
            attended_sequence=attn_out.attended_sequence,
            bi_out=getattr(bigru_out, "raw_bi_states", None),
            tokens=features.tokens,
        )
        neural_prob = model_preds["blended_prob"]  # [0.0, 1.0]

        # 2. Compute Calibrated 6D Threat Dimensions
        urgency_raw = (
            min(1.0, features.urgency_cue_count / 2.5) * 0.50
            + (bert_out.intent_profile.get("account_takeover_pretext", 0.1) * 0.25)
            + (neural_prob * 0.25)
        )
        urgency_intensity = float(min(1.0, max(0.03, urgency_raw)))

        brand_raw = (
            (0.55 if features.is_display_name_spoofed else 0.0)
            + (0.30 if features.reply_to_mismatch else 0.0)
            + (0.35 if features.is_free_mail_provider and (features.authority_impersonation_count > 0 or features.financial_lure_count > 0) else 0.0)
            + (0.40 if features.has_homoglyph_url or features.is_typosquatted_url else 0.0)
        )
        brand_dissonance = float(min(1.0, max(0.03, brand_raw)))

        coercive_raw = (
            min(1.0, features.fear_intimidation_count / 2.0) * 0.35
            + min(1.0, features.credential_harvest_call_count / 1.5) * 0.35
            + min(1.0, features.financial_lure_count / 2.0) * 0.15
            + (neural_prob * 0.25)
        )
        coercive_gradient = float(min(1.0, max(0.03, coercive_raw)))

        if features.url_count > 0:
            url_raw = (
                (min(1.0, features.max_url_entropy / 6.0) * 0.20)
                + (0.45 if features.has_ip_literal_url else 0.0)
                + (0.45 if features.has_homoglyph_url or features.is_typosquatted_url else 0.0)
                + (0.25 if features.has_shortened_url else 0.0)
                + (0.35 if features.has_anchor_mismatch else 0.0)
                + (0.15 if features.max_subdomain_depth >= 4 else 0.0)
            )
            url_entropy_dim = float(min(1.0, max(0.05, url_raw)))
        else:
            url_entropy_dim = 0.03

        auth_defect = float(min(1.0, max(0.02, 1.0 - features.auth_alignment_score)))
        temp_velocity = float(min(1.0, max(0.05, abs(bigru_out.temporal_threat_velocity) * 2.5 + (neural_prob * 0.35))))

        # 3. Composite Neural Threat Score (0 - 100)
        # Driven primarily by the trained neural+TFIDF classifier (65%) + structured 6D forensic dimensions (35%)
        structural_score = (
            urgency_intensity * 0.18
            + brand_dissonance * 0.22
            + coercive_gradient * 0.18
            + url_entropy_dim * 0.24
            + auth_defect * 0.15
            + temp_velocity * 0.03
        )
        composite = ((0.65 * neural_prob) + (0.35 * structural_score)) * 100.0

        # Mitigate false positives when authenticated + clean structural indicators + low legit-adjusted neural signal
        if (
            features.legit_signal_count >= 1
            and auth_defect <= 0.15
            and url_entropy_dim <= 0.25
            and brand_dissonance <= 0.15
            and features.credential_harvest_call_count == 0
        ):
            composite = min(composite, 28.0)

        # Elevate for unambiguous structural compromise markers
        if (
            features.has_ip_literal_url
            or features.has_homoglyph_url
            or (features.is_display_name_spoofed and (auth_defect >= 0.40 or features.financial_lure_count > 0 or features.credential_harvest_call_count > 0))
        ):
            composite = max(composite, 78.0)

        composite = round(float(max(0.0, min(100.0, composite))), 1)
        margin = abs(neural_prob - 0.5) * 2.0
        confidence = round(float(min(98.5, max(68.0, 74.0 + margin * 22.0))), 1)

        # 4. Dynamic Agent Routing Triggers for Stage 6 (Agentic Graph)
        trig_content = (
            urgency_intensity >= 0.25
            or coercive_gradient >= 0.25
            or features.credential_harvest_call_count > 0
            or features.financial_lure_count > 0
            or neural_prob >= 0.35
        )
        trig_url = features.url_count > 0 or url_entropy_dim >= 0.25
        trig_auth = auth_defect >= 0.15 or features.is_display_name_spoofed or features.is_free_mail_provider or features.reply_to_mismatch
        trig_rag = brand_dissonance >= 0.25 or composite >= 35.0 or features.authority_impersonation_count > 0

        if url_entropy_dim >= 0.45 and features.url_count > 0:
            p_mode = "URL_HEAVY"
        elif auth_defect >= 0.45 or features.is_display_name_spoofed or features.reply_to_mismatch:
            p_mode = "AUTH_SPOOF"
        elif urgency_intensity >= 0.45 or coercive_gradient >= 0.45 or features.financial_lure_count > 0:
            p_mode = "PSYCHOLOGICAL_COERCION"
        else:
            p_mode = "BALANCED"

        routing_triggers = AgentRoutingTriggers(
            trigger_content_agent=trig_content,
            trigger_url_agent=trig_url,
            trigger_auth_agent=trig_auth,
            trigger_threat_intel_rag=trig_rag,
            priority_investigation_mode=p_mode,
        )

        # 5. Dense 128-dim Unified Threat Embedding
        dense_vec = np.zeros(128, dtype=np.float32)
        bigru_state = np.array(bigru_out.concatenated_pooled_state[:64], dtype=np.float32)
        cls_state = np.array(bert_out.cls_embedding[:32], dtype=np.float32)
        tab_state = np.array(features.raw_feature_vector[:16], dtype=np.float32)

        dense_vec[: len(bigru_state)] = bigru_state
        dense_vec[64 : 64 + len(cls_state)] = cls_state
        dense_vec[96 : 96 + len(tab_state)] = tab_state
        dense_vec[112:120] = [
            urgency_intensity,
            brand_dissonance,
            coercive_gradient,
            url_entropy_dim,
            auth_defect,
            temp_velocity,
            model_preds["neural_prob"],
            model_preds["tfidf_prob"],
        ]

        norm = np.linalg.norm(dense_vec) + 1e-9
        normalized_dense = dense_vec / norm

        summary = (
            f"Trained Neural-Semantic Model (Neural: {int(model_preds['neural_prob']*100)}%, "
            f"TF-IDF Calibrator: {int(model_preds['tfidf_prob']*100)}%) & 6D Threat Vector "
            f"synthesized a composite score of {composite}/100. Dominant path: {p_mode}."
        )

        return UnifiedFeatureRepresentation(
            neural_composite_risk_score=composite,
            confidence_estimate=confidence,
            threat_dimensions=ThreatVectorDimensions(
                semantic_urgency_intensity=round(urgency_intensity, 3),
                brand_impersonation_dissonance=round(brand_dissonance, 3),
                coercive_sentiment_gradient=round(coercive_gradient, 3),
                deceptive_url_entropy=round(url_entropy_dim, 3),
                auth_cryptographic_defect=round(auth_defect, 3),
                temporal_escalation_velocity=round(temp_velocity, 3),
            ),
            routing_triggers=routing_triggers,
            top_attended_tokens=attn_out.critical_focus_tokens,
            unified_embedding_vector=[round(float(v), 4) for v in normalized_dense],
            subsystem_activations={
                "bert_cls_energy": bert_out.semantic_energy,
                "attention_residual_norm": attn_out.layer_norm_residual_energy,
                "bigru_temporal_norm": bigru_out.recurrent_memory_energy,
                "tabular_alignment_norm": features.auth_alignment_score,
                "trained_neural_prob": round(model_preds["neural_prob"], 4),
                "calibrated_tfidf_prob": round(model_preds["tfidf_prob"], 4),
            },
            representation_summary=summary,
        )


feature_representation_synthesizer = FeatureRepresentationSynthesizer()
