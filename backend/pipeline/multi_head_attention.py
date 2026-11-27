import numpy as np
from typing import List, Any
from pydantic import BaseModel, Field

from backend.models.neural_runtime import neural_runtime


class TokenCorrelation(BaseModel):
    token_a: str
    token_b: str
    attention_weight: float
    semantic_role: str


class MultiHeadAttentionOutput(BaseModel):
    num_heads: int = 8
    seq_length: int
    attended_sequence: List[List[float]] = Field(..., description="L x 128 attended contextual projection")
    attention_heatmap_preview: List[List[float]] = Field(..., description="L x L cross-token attention matrix")
    top_token_correlations: List[TokenCorrelation] = Field(default_factory=list)
    mean_attention_entropy: float
    critical_focus_tokens: List[str] = Field(default_factory=list)
    layer_norm_residual_energy: float


class MultiHeadAttentionLayer:
    """
    Stage 3: Trained Multi-Head Self-Attention Layer (8 Heads).
    Executes the trained PyTorch MultiheadAttention + Residual LayerNorm over
    Stage 2 contextual embeddings and extracts salient focus tokens.
    """

    def __init__(self, num_heads: int = 8, d_model: int = 128):
        self.num_heads = num_heads
        self.d_model = d_model

    def compute_attention(self, sequence_matrix: Any, tokens: List[str]) -> MultiHeadAttentionOutput:
        normed_attended, avg_attn, critical_tokens = neural_runtime.attend_stage3(sequence_matrix, tokens)
        seq_len = normed_attended.shape[0]
        if seq_len == 0:
            return MultiHeadAttentionOutput(
                num_heads=self.num_heads,
                seq_length=0,
                attended_sequence=[],
                attention_heatmap_preview=[],
                top_token_correlations=[],
                mean_attention_entropy=0.0,
                critical_focus_tokens=[],
                layer_norm_residual_energy=0.0,
            )

        special = {"[CLS]", "[SEP]", "<CLS>", "<SEP>", "<PAD>", "<URL>", "<EMAIL>", "<NUM>"}
        threat_markers = {"urgent", "suspended", "verify", "password", "wire", "invoice", "unauthorized", "login", "blocked"}

        correlations: List[TokenCorrelation] = []
        limit = min(seq_len, len(tokens))
        for i in range(limit):
            if tokens[i] in special or len(tokens[i]) <= 2:
                continue
            for j in range(limit):
                if i == j or tokens[j] in special or len(tokens[j]) <= 2:
                    continue
                w = float(avg_attn[i, j])
                if w > 0.05:
                    role = (
                        "Urgency-Action Dependency"
                        if tokens[i].lower() in threat_markers or tokens[j].lower() in threat_markers
                        else "Contextual Co-reference"
                    )
                    correlations.append(
                        TokenCorrelation(
                            token_a=tokens[i],
                            token_b=tokens[j],
                            attention_weight=round(w, 4),
                            semantic_role=role,
                        )
                    )

        correlations = sorted(correlations, key=lambda x: x.attention_weight, reverse=True)[:8]

        entropy = -np.sum(avg_attn * np.log(avg_attn + 1e-9), axis=-1)
        mean_entropy = float(np.mean(entropy))

        heatmap_sub = [
            [round(float(val), 4) for val in row[: min(16, seq_len)]]
            for row in avg_attn[: min(16, seq_len)]
        ]
        attended_sub = [[round(float(val), 4) for val in row] for row in normed_attended]

        return MultiHeadAttentionOutput(
            num_heads=self.num_heads,
            seq_length=seq_len,
            attended_sequence=attended_sub,
            attention_heatmap_preview=heatmap_sub,
            top_token_correlations=correlations,
            mean_attention_entropy=round(mean_entropy, 3),
            critical_focus_tokens=critical_tokens,
            layer_norm_residual_energy=round(float(np.mean(np.abs(normed_attended))), 4),
        )


multi_head_attention = MultiHeadAttentionLayer()
