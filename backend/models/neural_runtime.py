import os
import pickle
import threading
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch

from backend.models.neural_phishing_net import (
    NeuralPhishingNet,
    STOPWORDS,
    encode_tokens_to_ids,
    tokenize_email_text,
)

SAVED_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved")
CHECKPOINT_PATH = os.path.join(SAVED_DIR, "neural_phishing_checkpoint.pt")
TFIDF_PATH = os.path.join(SAVED_DIR, "tfidf_calibrator.pkl")


class NeuralModelRuntime:
    """
    Singleton thread-safe runtime for the trained PyTorch NeuralPhishingNet
    (Embedding -> 8-Head Self-Attention -> BiGRU -> Tabular Fusion)
    and calibrated Word+Char TF-IDF semantic classifier.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._loaded = False
        self.model: Optional[NeuralPhishingNet] = None
        self.vocab: Dict[str, int] = {}
        self.max_seq_len: int = 96
        self.d_model: int = 128
        self.num_heads: int = 8
        self.gru_hidden: int = 128
        self.neural_weight: float = 0.55
        self.tfidf_vectorizer: Any = None
        self.tfidf_clf: Any = None
        self.test_metrics: Dict[str, Any] = {}

    def ensure_loaded(self) -> bool:
        if self._loaded:
            return self.model is not None
        with self._lock:
            if self._loaded:
                return self.model is not None
            try:
                if os.path.exists(CHECKPOINT_PATH):
                    ckpt = torch.load(CHECKPOINT_PATH, map_location="cpu", weights_only=False)
                    cfg = ckpt.get("config", {})
                    self.vocab = ckpt.get("vocab", {})
                    self.max_seq_len = int(cfg.get("max_seq_len", 96))
                    self.d_model = int(cfg.get("d_model", 128))
                    self.num_heads = int(cfg.get("num_heads", 8))
                    self.gru_hidden = int(cfg.get("gru_hidden", 128))
                    self.neural_weight = float(ckpt.get("ensemble_neural_weight", 0.55))
                    self.test_metrics = ckpt.get("test_metrics", {})

                    model = NeuralPhishingNet(
                        vocab_size=int(cfg.get("vocab_size", len(self.vocab))),
                        d_model=self.d_model,
                        num_heads=self.num_heads,
                        gru_hidden=self.gru_hidden,
                        tabular_dim=int(cfg.get("tabular_dim", 16)),
                        max_seq_len=self.max_seq_len,
                        dropout=0.0,
                    )
                    model.load_state_dict(ckpt["model_state_dict"])
                    model.eval()
                    self.model = model

                if os.path.exists(TFIDF_PATH):
                    with open(TFIDF_PATH, "rb") as f:
                        bundle = pickle.load(f)
                        self.tfidf_vectorizer = bundle.get("vectorizer")
                        self.tfidf_clf = bundle.get("classifier")
            except Exception as e:
                print(f"[NeuralRuntime] Warning: Failed to load trained neural checkpoint ({e})")
                self.model = None
            finally:
                self._loaded = True
            return self.model is not None

    def encode_stage2(
        self, tokens: List[str], subject: str = "", sender: str = ""
    ) -> Tuple[np.ndarray, List[str]]:
        """Runs Stage 2 trained Token Embedding + Sinusoidal Positional Encoding + LayerNorm."""
        if not tokens and (subject or sender):
            tokens = tokenize_email_text(f"{subject} {sender}", max_tokens=self.max_seq_len - 2)
        if self.ensure_loaded() and self.model is not None:
            ids, active_tokens, _ = encode_tokens_to_ids(tokens, self.vocab, max_seq_len=self.max_seq_len)
            seq_len = len(active_tokens)
            ids_t = torch.tensor([ids[:seq_len]], dtype=torch.long)
            with torch.no_grad():
                x_emb = self.model.embedding(ids_t)
                x_pos = self.model.pos_encoding(x_emb)
                seq_emb = self.model.embed_norm(x_pos).squeeze(0).cpu().numpy()  # (L, 128)
            return seq_emb, active_tokens

        # Deterministic fallback if checkpoint absent
        active_tokens = ["<CLS>"] + tokens[: self.max_seq_len - 2] + ["<SEP>"]
        return np.zeros((len(active_tokens), self.d_model), dtype=np.float32), active_tokens

    def attend_stage3(
        self, sequence_matrix: Any, tokens: List[str]
    ) -> Tuple[np.ndarray, np.ndarray, List[str]]:
        """Runs Stage 3 trained 8-Head Self-Attention + Residual LayerNorm."""
        X = np.array(sequence_matrix, dtype=np.float32)
        seq_len = X.shape[0]
        if seq_len == 0:
            return np.zeros((0, self.d_model), dtype=np.float32), np.zeros((0, 0), dtype=np.float32), []

        if X.shape[1] != self.d_model:
            fixed = np.zeros((seq_len, self.d_model), dtype=np.float32)
            copy_d = min(X.shape[1], self.d_model)
            fixed[:, :copy_d] = X[:, :copy_d]
            X = fixed

        if self.ensure_loaded() and self.model is not None:
            x_t = torch.tensor(X, dtype=torch.float32).unsqueeze(0)  # (1, L, 128)
            with torch.no_grad():
                attn_out, attn_weights = self.model.mha(
                    query=x_t,
                    key=x_t,
                    value=x_t,
                    need_weights=True,
                    average_attn_weights=True,
                )
                normed = self.model.attn_norm(x_t + attn_out).squeeze(0).cpu().numpy()
                avg_attn = attn_weights.squeeze(0).cpu().numpy()
        else:
            normed = X
            avg_attn = np.eye(seq_len, dtype=np.float32)

        # Rank salient non-stopword tokens by incoming attention mass
        token_importance = np.sum(avg_attn, axis=0)
        sorted_indices = np.argsort(-token_importance)
        critical_tokens: List[str] = []
        seen = set()
        for idx in sorted_indices:
            if idx >= len(tokens):
                continue
            tok = tokens[idx]
            tok_l = tok.lower()
            if tok in ("<CLS>", "<SEP>", "<PAD>", "[CLS]", "[SEP]", "<URL>", "<EMAIL>", "<NUM>"):
                continue
            if tok_l in STOPWORDS or len(tok_l) <= 2 or tok_l in seen:
                continue
            seen.add(tok_l)
            critical_tokens.append(tok)
            if len(critical_tokens) >= 6:
                break

        return normed, avg_attn, critical_tokens

    def bigru_stage4(
        self, attended_sequence: Any
    ) -> Tuple[np.ndarray, np.ndarray, float, float, float, List[float]]:
        """Runs Stage 4 trained Bidirectional GRU layer."""
        X = np.array(attended_sequence, dtype=np.float32)
        if X.ndim != 2 or X.shape[0] == 0:
            bi_dim = self.gru_hidden * 2
            return (
                np.zeros((0, bi_dim), dtype=np.float32),
                np.zeros(bi_dim, dtype=np.float32),
                0.0,
                0.0,
                0.0,
                [],
            )

        if X.shape[1] != self.d_model:
            fixed = np.zeros((X.shape[0], self.d_model), dtype=np.float32)
            copy_d = min(X.shape[1], self.d_model)
            fixed[:, :copy_d] = X[:, :copy_d]
            X = fixed

        if self.ensure_loaded() and self.model is not None:
            x_t = torch.tensor(X, dtype=torch.float32).unsqueeze(0)  # (1, L, 128)
            with torch.no_grad():
                bi_out_t, _ = self.model.bigru(x_t)  # (1, L, 256)
                attn_logits = self.model.token_pool_attn(bi_out_t).squeeze(-1)
                salience = torch.softmax(attn_logits, dim=-1)
                attn_pooled = torch.sum(bi_out_t * salience.unsqueeze(-1), dim=1).squeeze(0).cpu().numpy()
                bi_out = bi_out_t.squeeze(0).cpu().numpy()
        else:
            bi_dim = self.gru_hidden * 2
            bi_out = np.zeros((X.shape[0], bi_dim), dtype=np.float32)
            attn_pooled = np.zeros(bi_dim, dtype=np.float32)

        f_states = bi_out[:, : self.gru_hidden]
        b_states = bi_out[:, self.gru_hidden :]
        f_norm = float(np.mean(np.linalg.norm(f_states, axis=-1)))
        b_norm = float(np.mean(np.linalg.norm(b_states, axis=-1)))
        step_magnitudes = [float(np.linalg.norm(bi_out[t])) for t in range(bi_out.shape[0])]
        velocity = (
            (step_magnitudes[-1] - step_magnitudes[0]) / float(len(step_magnitudes))
            if len(step_magnitudes) >= 2
            else 0.0
        )

        norm = np.linalg.norm(attn_pooled) + 1e-9
        pooled_unit = attn_pooled / norm
        return bi_out, pooled_unit, f_norm, b_norm, velocity, step_magnitudes

    def predict_stage5(
        self,
        text: str,
        raw_feature_vector: List[float],
        attended_sequence: Optional[Any] = None,
        bi_out: Optional[np.ndarray] = None,
        tokens: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Runs Stage 5 trained Neural Fusion Classifier Head + Calibrated TF-IDF Semantic Classifier.
        Returns calibrated probabilities [0.0, 1.0].
        """
        neural_prob = 0.5
        tfidf_prob = 0.5
        has_neural = False
        has_tfidf = False

        if self.ensure_loaded() and self.model is not None:
            try:
                tab_t = torch.tensor([raw_feature_vector[:16]], dtype=torch.float32)
                with torch.no_grad():
                    if bi_out is not None and attended_sequence is not None and len(bi_out) > 0:
                        bi_t = torch.tensor(bi_out, dtype=torch.float32).unsqueeze(0)
                        att_t = torch.tensor(attended_sequence, dtype=torch.float32).unsqueeze(0)
                        attn_logits = self.model.token_pool_attn(bi_t).squeeze(-1)
                        salience = torch.softmax(attn_logits, dim=-1)
                        attn_pooled = torch.sum(bi_t * salience.unsqueeze(-1), dim=1)
                        max_pooled = torch.max(bi_t, dim=1).values
                        cls_rep = att_t[:, 0, :]
                        tab_rep = self.model.tab_proj(tab_t)
                        unified = torch.cat([attn_pooled, max_pooled, cls_rep, tab_rep], dim=-1)
                        logit = self.model.fusion_mlp(unified).squeeze(-1)
                        neural_prob = float(torch.sigmoid(logit).item())
                    else:
                        toks = tokens or tokenize_email_text(text, max_tokens=self.max_seq_len - 2)
                        ids, _, mask = encode_tokens_to_ids(toks, self.vocab, max_seq_len=self.max_seq_len)
                        logit = self.model(
                            torch.tensor([ids], dtype=torch.long),
                            torch.tensor([mask], dtype=torch.long),
                            tab_t,
                        )
                        neural_prob = float(torch.sigmoid(logit).item())
                has_neural = True
            except Exception as e:
                print(f"[NeuralRuntime] Neural forward error: {e}")

        if self.tfidf_vectorizer is not None and self.tfidf_clf is not None and text.strip():
            try:
                X_vec = self.tfidf_vectorizer.transform([text])
                tfidf_prob = float(self.tfidf_clf.predict_proba(X_vec)[0, 1])
                has_tfidf = True
            except Exception:
                pass

        if has_neural and has_tfidf:
            blended = (self.neural_weight * neural_prob) + ((1.0 - self.neural_weight) * tfidf_prob)
        elif has_neural:
            blended = neural_prob
        elif has_tfidf:
            blended = tfidf_prob
        else:
            blended = 0.25

        return {
            "blended_prob": float(np.clip(blended, 0.0, 1.0)),
            "neural_prob": float(np.clip(neural_prob, 0.0, 1.0)),
            "tfidf_prob": float(np.clip(tfidf_prob, 0.0, 1.0)),
            "model_loaded": has_neural or has_tfidf,
        }


neural_runtime = NeuralModelRuntime()
