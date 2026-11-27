import math
import re
from typing import Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

SPECIAL_TOKENS = {
    "<PAD>": 0,
    "<UNK>": 1,
    "<CLS>": 2,
    "<SEP>": 3,
    "<URL>": 4,
    "<EMAIL>": 5,
    "<NUM>": 6,
}

STOPWORDS = {
    "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for", "of",
    "with", "by", "from", "as", "is", "was", "are", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "could", "should",
    "may", "might", "can", "this", "that", "these", "those", "i", "you", "he",
    "she", "it", "we", "they", "me", "him", "her", "us", "them", "my", "your",
    "his", "its", "our", "their", "what", "which", "who", "whom", "if", "so",
    "no", "not", "only", "just", "all", "any", "both", "each", "more", "most",
    "other", "some", "such", "than", "too", "very", "s", "t", "re", "ve", "ll",
    "d", "m", "o", "enron", "ect", "hou", "com", "www", "http", "https",
}


def tokenize_email_text(text: str, max_tokens: int = 94) -> List[str]:
    """
    Normalizes and tokenizes email text into clean semantic tokens.
    Replaces raw URLs, email addresses, and long numeric sequences with
    informative canonical markers while preserving domain/path sub-tokens.
    """
    if not text:
        return []
    text_lower = text.lower()
    # Extract salient domain/path hints alongside canonical markers
    text_norm = re.sub(r"https?://([^\s<>\"'()]+)", r" <URL> \1 ", text_lower)
    text_norm = re.sub(r"[\w\.\+-]+@([\w\.-]+\.\w+)", r" <EMAIL> \1 ", text_norm)
    text_norm = re.sub(r"\b\d{4,}\b", " <NUM> ", text_norm)

    raw_tokens = re.findall(r"<(?:url|email|num)>|[a-z0-9][a-z0-9'\-]{0,30}", text_norm)
    # Map lowercase markers back to canonical tokens
    cleaned: List[str] = []
    for tok in raw_tokens:
        if tok == "<url>":
            cleaned.append("<URL>")
        elif tok == "<email>":
            cleaned.append("<EMAIL>")
        elif tok == "<num>":
            cleaned.append("<NUM>")
        else:
            cleaned.append(tok)
        if len(cleaned) >= max_tokens:
            break
    return cleaned


def encode_tokens_to_ids(
    tokens: List[str],
    vocab: Dict[str, int],
    max_seq_len: int = 96,
) -> Tuple[List[int], List[str], List[int]]:
    """
    Wraps tokens with <CLS> and <SEP>, maps to vocab IDs, and pads to max_seq_len.
    Returns (padded_ids, active_tokens, attention_mask).
    """
    trimmed = tokens[: max_seq_len - 2]
    active_tokens = ["<CLS>"] + trimmed + ["<SEP>"]
    unk_id = SPECIAL_TOKENS["<UNK>"]
    pad_id = SPECIAL_TOKENS["<PAD>"]

    ids = [vocab.get(t, unk_id) for t in active_tokens]
    mask = [1] * len(ids)

    pad_len = max_seq_len - len(ids)
    if pad_len > 0:
        ids.extend([pad_id] * pad_len)
        mask.extend([0] * pad_len)

    return ids[:max_seq_len], active_tokens, mask[:max_seq_len]


class SinusoidalPositionalEncoding(nn.Module):
    """Fixed sinusoidal positional encoding added to learned token embeddings."""

    def __init__(self, d_model: int = 128, max_len: int = 128):
        super().__init__()
        pe = torch.zeros(max_len, d_model)
        position = torch.arange(0, max_len, dtype=torch.float32).unsqueeze(1)
        div_term = torch.exp(
            torch.arange(0, d_model, 2, dtype=torch.float32) * (-math.log(10000.0) / d_model)
        )
        pe[:, 0::2] = torch.sin(position * div_term)
        pe[:, 1::2] = torch.cos(position * div_term)
        self.register_buffer("pe", pe.unsqueeze(0))  # (1, max_len, d_model)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x + 0.15 * self.pe[:, : x.size(1), :]


class NeuralPhishingNet(nn.Module):
    """
    Real End-to-End PyTorch Neural Phishing Detection Architecture:
      Stage 2: Learned Token Embedding + Sinusoidal Positional Encoding + LayerNorm (d_model=128)
      Stage 3: 8-Head Multi-Head Self-Attention + Residual LayerNorm (exposes per-head/avg attention weights)
      Stage 4: Bidirectional GRU (hidden=128, bidirectional=True -> 256-dim pooled state)
      Stage 5: Attention-Pooled Semantic Vector + Tabular Feature Branch -> Gated Classifier Head
    """

    def __init__(
        self,
        vocab_size: int,
        d_model: int = 128,
        num_heads: int = 8,
        gru_hidden: int = 128,
        tabular_dim: int = 16,
        max_seq_len: int = 96,
        dropout: float = 0.2,
    ):
        super().__init__()
        self.vocab_size = vocab_size
        self.d_model = d_model
        self.num_heads = num_heads
        self.gru_hidden = gru_hidden
        self.tabular_dim = tabular_dim
        self.max_seq_len = max_seq_len

        # Stage 2: Token Embedding + Positional Encoding
        self.embedding = nn.Embedding(vocab_size, d_model, padding_idx=0)
        self.pos_encoding = SinusoidalPositionalEncoding(d_model=d_model, max_len=max_seq_len)
        self.embed_norm = nn.LayerNorm(d_model)
        self.embed_dropout = nn.Dropout(dropout)

        # Stage 3: 8-Head Self-Attention
        self.mha = nn.MultiheadAttention(
            embed_dim=d_model,
            num_heads=num_heads,
            dropout=dropout,
            batch_first=True,
        )
        self.attn_norm = nn.LayerNorm(d_model)
        self.attn_dropout = nn.Dropout(dropout)

        # Stage 4: Bidirectional GRU
        self.bigru = nn.GRU(
            input_size=d_model,
            hidden_size=gru_hidden,
            num_layers=1,
            batch_first=True,
            bidirectional=True,
        )
        bi_dim = gru_hidden * 2  # 256

        # Learned Token Salience Pooling over BiGRU states
        self.token_pool_attn = nn.Linear(bi_dim, 1)

        # Tabular Structural Branch (Stage 1 16-d raw_feature_vector)
        self.tab_proj = nn.Sequential(
            nn.LayerNorm(tabular_dim),
            nn.Linear(tabular_dim, 64),
            nn.GELU(),
            nn.Dropout(dropout),
        )

        # Stage 5: Unified Neural-Tabular Classifier Head
        # Inputs: attn-pooled BiGRU (256) + max-pooled BiGRU (256) + attended CLS (128) + tab (64) = 704
        fused_in_dim = bi_dim * 2 + d_model + 64
        self.fusion_mlp = nn.Sequential(
            nn.Linear(fused_in_dim, 128),
            nn.LayerNorm(128),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(128, 1),
        )

    def forward_stages(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        tabular_features: Optional[torch.Tensor] = None,
    ) -> Dict[str, torch.Tensor]:
        """Executes Stages 2-5 and returns intermediate tensors + final phishing logit."""
        batch_size, seq_len = input_ids.shape
        if tabular_features is None:
            tabular_features = torch.zeros(
                (batch_size, self.tabular_dim), dtype=torch.float32, device=input_ids.device
            )

        # Stage 2: Token + Positional Embeddings
        x_emb = self.embedding(input_ids)
        x_pos = self.pos_encoding(x_emb)
        seq_embeddings = self.embed_dropout(self.embed_norm(x_pos))  # (B, L, 128)

        # Stage 3: 8-Head Self-Attention
        key_padding_mask = attention_mask == 0
        attn_out, attn_weights = self.mha(
            query=seq_embeddings,
            key=seq_embeddings,
            value=seq_embeddings,
            key_padding_mask=key_padding_mask,
            need_weights=True,
            average_attn_weights=True,
        )
        attended_seq = self.attn_norm(seq_embeddings + self.attn_dropout(attn_out))  # (B, L, 128)

        # Stage 4: BiGRU over attended sequence
        bi_out, _ = self.bigru(attended_seq)  # (B, L, 256)

        # Mask padded positions before pooling
        mask_f = attention_mask.unsqueeze(-1).float()  # (B, L, 1)
        attn_logits = self.token_pool_attn(bi_out).squeeze(-1)  # (B, L)
        attn_logits = attn_logits.masked_fill(attention_mask == 0, -1e9)
        token_salience = F.softmax(attn_logits, dim=-1)  # (B, L)

        attn_pooled_bi = torch.sum(bi_out * token_salience.unsqueeze(-1), dim=1)  # (B, 256)
        masked_bi_for_max = bi_out.masked_fill(mask_f == 0, -1e9)
        max_pooled_bi = torch.max(masked_bi_for_max, dim=1).values  # (B, 256)
        cls_rep = attended_seq[:, 0, :]  # (B, 128)

        # Stage 5: Tabular + Neural Fusion
        tab_rep = self.tab_proj(tabular_features)  # (B, 64)
        unified_vec = torch.cat([attn_pooled_bi, max_pooled_bi, cls_rep, tab_rep], dim=-1)  # (B, 704)
        logits = self.fusion_mlp(unified_vec).squeeze(-1)  # (B,)

        return {
            "logits": logits,
            "seq_embeddings": seq_embeddings,
            "attended_seq": attended_seq,
            "attn_weights": attn_weights,
            "bi_out": bi_out,
            "token_salience": token_salience,
            "attn_pooled_bi": attn_pooled_bi,
            "cls_rep": cls_rep,
            "unified_vec": unified_vec,
        }

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        tabular_features: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        return self.forward_stages(input_ids, attention_mask, tabular_features)["logits"]
