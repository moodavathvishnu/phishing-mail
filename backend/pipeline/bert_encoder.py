import re
import numpy as np
from typing import List, Dict
from pydantic import BaseModel, Field

from backend.models.neural_runtime import neural_runtime


class BERTEncodedOutput(BaseModel):
    token_count: int
    tokens: List[str]
    d_model: int = 128
    cls_embedding: List[float] = Field(..., description="128-dim [CLS] / pooled contextual semantic embedding")
    sequence_embeddings: List[List[float]] = Field(..., description="L x 128 contextual token embedding matrix")
    semantic_energy: float
    intent_profile: Dict[str, float]
    model_name: str = "Trained Neural Transformer-BiGRU Encoder (d_model=128, heads=8)"


class BERTEncoder:
    """
    Stage 2: Trained Contextual Token & Positional Encoder.
    Encodes email tokens into learned 128-dim contextual embeddings with
    sinusoidal positional encodings and LayerNorm from the trained neural model.
    """

    def __init__(self, d_model: int = 128, max_seq_len: int = 96):
        self.d_model = d_model
        self.max_seq_len = max_seq_len

    def encode(self, tokens: List[str], subject: str = "", sender: str = "") -> BERTEncodedOutput:
        """Encodes token sequence into learned contextual representations."""
        seq_emb, active_tokens = neural_runtime.encode_stage2(tokens=tokens, subject=subject, sender=sender)
        seq_len = len(active_tokens)

        if seq_len > 0:
            cls_vec = seq_emb[0]
            cls_norm = float(np.linalg.norm(cls_vec)) + 1e-9
            pooled_cls = cls_vec / cls_norm
            energy = float(np.mean(np.abs(seq_emb)))
        else:
            pooled_cls = np.zeros(self.d_model, dtype=np.float32)
            energy = 0.0

        text_lower = f"{subject} {' '.join(tokens)}".lower()
        cred_hit = bool(re.search(r"\b(verify|password|sign in|login|credentials?|reset)\b", text_lower))
        fin_hit = bool(re.search(r"\b(wire|invoice|payment|bank|routing|payroll|remittance)\b", text_lower))
        ato_hit = bool(re.search(r"\b(suspended|unauthorized|breach|locked|blocked|deactivated|expires?)\b", text_lower))

        intent_profile = {
            "credential_harvesting": 0.85 if cred_hit else 0.10,
            "financial_wire_fraud": 0.88 if fin_hit else 0.08,
            "account_takeover_pretext": 0.90 if ato_hit else 0.10,
            "benign_communication": 0.92 if not (cred_hit or fin_hit or ato_hit) else 0.08,
        }

        seq_list = [[round(float(val), 4) for val in row] for row in seq_emb]
        cls_list = [round(float(val), 4) for val in pooled_cls]

        return BERTEncodedOutput(
            token_count=seq_len,
            tokens=active_tokens,
            d_model=neural_runtime.d_model,
            cls_embedding=cls_list,
            sequence_embeddings=seq_list,
            semantic_energy=round(energy, 4),
            intent_profile=intent_profile,
            model_name="Trained Neural Transformer-BiGRU Encoder (d_model=128, heads=8)",
        )


bert_encoder = BERTEncoder()
