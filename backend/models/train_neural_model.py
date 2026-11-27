import os
import sys
import time
import pickle
from collections import Counter
from typing import Dict, List, Tuple

# Prevent Windows OpenMP duplicate library issues while allowing multi-threaded CPU training
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion

# Add phising 2 root to sys.path
PHISING2_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if PHISING2_ROOT not in sys.path:
    sys.path.insert(0, PHISING2_ROOT)

from backend.models.neural_phishing_net import (
    NeuralPhishingNet,
    SPECIAL_TOKENS,
    encode_tokens_to_ids,
    tokenize_email_text,
)
from backend.pipeline.email_features import email_feature_extractor

WORKSPACE_ROOT = os.path.dirname(PHISING2_ROOT)
CSV_PATH = os.path.join(WORKSPACE_ROOT, "Phishing_Email.csv")
SAVED_DIR = os.path.join(PHISING2_ROOT, "backend", "models", "saved")
CHECKPOINT_PATH = os.path.join(SAVED_DIR, "neural_phishing_checkpoint.pt")
TFIDF_PATH = os.path.join(SAVED_DIR, "tfidf_calibrator.pkl")

RANDOM_SEED = 42
MAX_SEQ_LEN = 64
MAX_VOCAB_SIZE = 15000


def build_vocab(tokenized_texts: List[List[str]], max_vocab: int = MAX_VOCAB_SIZE, min_freq: int = 2) -> Dict[str, int]:
    counter = Counter()
    for toks in tokenized_texts:
        counter.update(toks)
    vocab = dict(SPECIAL_TOKENS)
    for tok, freq in counter.most_common(max_vocab - len(SPECIAL_TOKENS)):
        if freq < min_freq:
            break
        if tok not in vocab:
            vocab[tok] = len(vocab)
    return vocab


def prepare_tensors(
    texts: List[str],
    labels: np.ndarray,
    vocab: Dict[str, int],
    max_seq_len: int = MAX_SEQ_LEN,
) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    all_ids, all_masks, all_tabs = [], [], []
    for text in texts:
        feats = email_feature_extractor.extract(body_plain=text)
        ids, _, mask = encode_tokens_to_ids(feats.tokens, vocab, max_seq_len=max_seq_len)
        all_ids.append(ids)
        all_masks.append(mask)
        all_tabs.append(feats.raw_feature_vector)

    return (
        torch.tensor(all_ids, dtype=torch.long),
        torch.tensor(all_masks, dtype=torch.long),
        torch.tensor(all_tabs, dtype=torch.float32),
        torch.tensor(labels, dtype=torch.float32),
    )


def compute_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.5) -> Dict[str, float]:
    preds = (probs >= threshold).astype(int)
    return {
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
    }


def predict_neural(model: NeuralPhishingNet, ids: torch.Tensor, masks: torch.Tensor, tabs: torch.Tensor, batch_size: int = 256) -> np.ndarray:
    model.eval()
    probs_list = []
    with torch.no_grad():
        for i in range(0, len(ids), batch_size):
            logits = model(ids[i : i + batch_size], masks[i : i + batch_size], tabs[i : i + batch_size])
            probs_list.append(torch.sigmoid(logits).cpu().numpy())
    return np.concatenate(probs_list, axis=0)


def train_and_save():
    t0 = time.time()
    torch.manual_seed(RANDOM_SEED)
    torch.set_num_threads(2)
    np.random.seed(RANDOM_SEED)
    os.makedirs(SAVED_DIR, exist_ok=True)

    print(f"[*] Loading dataset from {CSV_PATH}...")
    df = pd.read_csv(CSV_PATH).dropna(subset=["Email Text", "Email Type"]).copy()
    df["Email Type"] = df["Email Type"].astype(str).str.strip()
    df["label"] = df["Email Type"].map({"Safe Email": 0, "Phishing Email": 1})
    df = df.dropna(subset=["label"]).copy()
    df["label"] = df["label"].astype(int)
    df["text"] = df["Email Text"].astype(str).str.slice(0, 4000).str.replace(r"[\r\n\t]+", " ", regex=True).str.strip()
    df = df[df["text"].str.len() > 5].drop_duplicates(subset=["text"]).reset_index(drop=True)

    print(f"[*] Clean deduplicated dataset: {len(df)} emails ({sum(df['label']==0)} Safe, {sum(df['label']==1)} Phishing)")

    train_val_df, test_df = train_test_split(df, test_size=0.15, stratify=df["label"], random_state=RANDOM_SEED)
    train_df, val_df = train_test_split(train_val_df, test_size=0.15 / 0.85, stratify=train_val_df["label"], random_state=RANDOM_SEED)

    train_texts = train_df["text"].tolist()
    val_texts = val_df["text"].tolist()
    test_texts = test_df["text"].tolist()

    y_train = train_df["label"].to_numpy()
    y_val = val_df["label"].to_numpy()
    y_test = test_df["label"].to_numpy()

    print(f"[*] Split sizes -> Train: {len(train_texts)}, Val: {len(val_texts)}, Test: {len(test_texts)}")

    # 1. Build vocabulary strictly on training data
    train_tokenized = [tokenize_email_text(t, max_tokens=MAX_SEQ_LEN - 2) for t in train_texts]
    vocab = build_vocab(train_tokenized, max_vocab=MAX_VOCAB_SIZE, min_freq=2)
    print(f"[*] Built vocabulary size: {len(vocab)}")

    # 2. Prepare PyTorch tensors
    print("[*] Extracting Stage-1 structural vectors & encoding token sequences...")
    tr_ids, tr_masks, tr_tabs, tr_y = prepare_tensors(train_texts, y_train, vocab)
    va_ids, va_masks, va_tabs, va_y = prepare_tensors(val_texts, y_val, vocab)
    te_ids, te_masks, te_tabs, te_y = prepare_tensors(test_texts, y_test, vocab)

    train_loader = DataLoader(TensorDataset(tr_ids, tr_masks, tr_tabs, tr_y), batch_size=512, shuffle=True)

    # 3. Train NeuralPhishingNet (Stage 2 Embedding -> Stage 3 8-Head Attention -> Stage 4 BiGRU -> Stage 5 Fusion)
    model = NeuralPhishingNet(
        vocab_size=len(vocab),
        d_model=128,
        num_heads=8,
        gru_hidden=128,
        tabular_dim=16,
        max_seq_len=MAX_SEQ_LEN,
        dropout=0.25,
    )

    n_pos = float(np.sum(y_train == 1))
    n_neg = float(np.sum(y_train == 0))
    pos_weight = torch.tensor([n_neg / max(1.0, n_pos)], dtype=torch.float32)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

    epochs = 4
    optimizer = torch.optim.AdamW(model.parameters(), lr=4e-3, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    best_val_auc = -1.0
    best_state = None

    print("[*] Training NeuralPhishingNet (Embedding -> 8-Head Attention -> BiGRU -> Fusion)...", flush=True)
    for epoch in range(1, epochs + 1):
        ep_t0 = time.time()
        model.train()
        running_loss = 0.0
        for b_ids, b_masks, b_tabs, b_y in train_loader:
            optimizer.zero_grad()
            logits = model(b_ids, b_masks, b_tabs)
            loss = criterion(logits, b_y)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            running_loss += loss.item() * b_ids.size(0)
        scheduler.step()

        val_probs = predict_neural(model, va_ids, va_masks, va_tabs)
        val_m = compute_metrics(y_val, val_probs)
        print(
            f"  Epoch {epoch}/{epochs} ({time.time()-ep_t0:.1f}s) | Loss: {running_loss/len(train_texts):.4f} | "
            f"Val Acc: {val_m['accuracy']:.4f} | Val F1: {val_m['f1']:.4f} | Val AUC: {val_m['roc_auc']:.4f}",
            flush=True,
        )
        if val_m["roc_auc"] > best_val_auc:
            best_val_auc = val_m["roc_auc"]
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)

    neural_val_probs = predict_neural(model, va_ids, va_masks, va_tabs)
    neural_test_probs = predict_neural(model, te_ids, te_masks, te_tabs)
    neural_test_m = compute_metrics(y_test, neural_test_probs)
    print(f"[*] NeuralPhishingNet Held-Out Test Metrics: {neural_test_m}")

    # 4. Fit Calibrated Word + Char-Ngram TF-IDF Semantic Classifier on Train Split
    print("[*] Fitting Calibrated Word + Char-Ngram TF-IDF Semantic Classifier...")
    vectorizer = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), max_features=30000, sublinear_tf=True, min_df=2)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=25000, sublinear_tf=True, min_df=3)),
    ])
    X_train_tfidf = vectorizer.fit_transform(train_texts)
    X_val_tfidf = vectorizer.transform(val_texts)
    X_test_tfidf = vectorizer.transform(test_texts)

    clf = LogisticRegression(C=2.5, max_iter=500, class_weight="balanced", random_state=RANDOM_SEED)
    clf.fit(X_train_tfidf, y_train)

    tfidf_val_probs = clf.predict_proba(X_val_tfidf)[:, 1]
    tfidf_test_probs = clf.predict_proba(X_test_tfidf)[:, 1]
    tfidf_test_m = compute_metrics(y_test, tfidf_test_probs)
    print(f"[*] TF-IDF Word+Char Held-Out Test Metrics: {tfidf_test_m}")

    # 5. Optimize ensemble blend weight alpha on Validation Set
    best_alpha = 0.55
    best_blend_f1 = -1.0
    for alpha in np.linspace(0.30, 0.75, 10):
        blend_val = alpha * neural_val_probs + (1.0 - alpha) * tfidf_val_probs
        f1 = f1_score(y_val, (blend_val >= 0.5).astype(int))
        if f1 > best_blend_f1:
            best_blend_f1 = f1
            best_alpha = float(round(alpha, 2))

    ensemble_test_probs = best_alpha * neural_test_probs + (1.0 - best_alpha) * tfidf_test_probs
    ensemble_test_m = compute_metrics(y_test, ensemble_test_probs)
    print(f"[*] Optimal Validation Blend (alpha={best_alpha:.2f} Neural + {1-best_alpha:.2f} TF-IDF) Test Metrics: {ensemble_test_m}")

    # 6. Save Checkpoint & Calibrator
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "vocab": vocab,
            "config": {
                "vocab_size": len(vocab),
                "d_model": 128,
                "num_heads": 8,
                "gru_hidden": 128,
                "tabular_dim": 16,
                "max_seq_len": MAX_SEQ_LEN,
            },
            "ensemble_neural_weight": best_alpha,
            "test_metrics": {
                "neural": neural_test_m,
                "tfidf": tfidf_test_m,
                "ensemble": ensemble_test_m,
            },
        },
        CHECKPOINT_PATH,
    )
    with open(TFIDF_PATH, "wb") as f:
        pickle.dump({"vectorizer": vectorizer, "classifier": clf}, f, protocol=pickle.HIGHEST_PROTOCOL)

    print(f"[OK] Saved neural checkpoint to {CHECKPOINT_PATH} ({os.path.getsize(CHECKPOINT_PATH)/1024/1024:.2f} MB)")
    print(f"[OK] Saved TF-IDF calibrator to {TFIDF_PATH} ({os.path.getsize(TFIDF_PATH)/1024/1024:.2f} MB)")
    print(f"[OK] Total training completed in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    train_and_save()
