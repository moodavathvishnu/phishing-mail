import numpy as np
from typing import Any, List, Optional
from pydantic import BaseModel, Field

from backend.models.neural_runtime import neural_runtime


class BiGRUOutput(BaseModel):
    hidden_dim: int = 128
    bidirectional_dim: int = 256
    sequence_length: int
    concatenated_pooled_state: List[float] = Field(..., description="256-dim concatenated bidirectional pooled hidden state")
    forward_state_norm: float
    backward_state_norm: float
    temporal_threat_velocity: float = Field(..., description="Rate of social engineering escalation across sequence steps")
    step_hidden_magnitudes: List[float] = Field(default_factory=list, description="Per-step combined hidden state energy")
    recurrent_memory_energy: float
    raw_bi_states: Optional[Any] = Field(default=None, exclude=True)


class BiGRULayer:
    """
    Stage 4: Trained Bidirectional Gated Recurrent Unit (BiGRU).
    Runs the trained PyTorch BiGRU over the Stage 3 attended token sequence.
    """

    def __init__(self, input_dim: int = 128, hidden_dim: int = 128):
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim

    def process_sequence(self, attended_sequence: List[List[float]]) -> BiGRUOutput:
        if not attended_sequence or len(attended_sequence) == 0:
            return BiGRUOutput(
                hidden_dim=self.hidden_dim,
                bidirectional_dim=self.hidden_dim * 2,
                sequence_length=0,
                concatenated_pooled_state=[0.0] * (self.hidden_dim * 2),
                forward_state_norm=0.0,
                backward_state_norm=0.0,
                temporal_threat_velocity=0.0,
                recurrent_memory_energy=0.0,
                raw_bi_states=None,
            )

        bi_out, pooled_unit, f_norm, b_norm, velocity, step_magnitudes = neural_runtime.bigru_stage4(attended_sequence)
        seq_len = bi_out.shape[0]
        memory_energy = float(np.mean(np.abs(bi_out))) if seq_len > 0 else 0.0

        return BiGRUOutput(
            hidden_dim=self.hidden_dim,
            bidirectional_dim=self.hidden_dim * 2,
            sequence_length=seq_len,
            concatenated_pooled_state=[round(float(v), 4) for v in pooled_unit],
            forward_state_norm=round(f_norm, 4),
            backward_state_norm=round(b_norm, 4),
            temporal_threat_velocity=round(velocity, 4),
            step_hidden_magnitudes=[round(v, 4) for v in step_magnitudes[:16]],
            recurrent_memory_energy=round(memory_energy, 4),
            raw_bi_states=bi_out,
        )


bigru_layer = BiGRULayer()
