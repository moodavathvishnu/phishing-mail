import os
import time
import pickle
import re
import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from typing import Dict, Any, List

def build_10k_rag_knowledge_base(
    csv_path: str = r"C:\Users\Vishnu\Phishing Email\Phishing_Email.csv",
    output_dir: str = os.path.join(os.path.dirname(__file__), "data"),
    sample_per_class: int = 5000,
    random_seed: int = 42
):
    """
    Builds a high-performance RAG knowledge base using 5,000 Safe and 5,000 Phishing emails
    from the provided dataset. Generates a pre-indexed vectorizer and metadata store.
    """
    print(f"[*] Starting 10k RAG Knowledge Base builder...")
    print(f"[*] Loading dataset from: {csv_path}")
    t0 = time.time()
    
    os.makedirs(output_dir, exist_ok=True)
    out_pickle = os.path.join(output_dir, "rag_knowledge_base_10k.pkl")

    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at {csv_path}")

    df = pd.read_csv(csv_path).dropna(subset=["Email Text", "Email Type"])
    
    # Clean label whitespace
    df["Email Type"] = df["Email Type"].astype(str).str.strip()
    
    safe_df = df[df["Email Type"] == "Safe Email"]
    phish_df = df[df["Email Type"] == "Phishing Email"]
    
    print(f"[*] Raw Counts - Safe: {len(safe_df)}, Phishing: {len(phish_df)}")
    
    n_safe = min(sample_per_class, len(safe_df))
    n_phish = min(sample_per_class, len(phish_df))
    
    safe_sampled = safe_df.sample(n=n_safe, random_state=random_seed)
    phish_sampled = phish_df.sample(n=n_phish, random_state=random_seed)
    
    combined = pd.concat([safe_sampled, phish_sampled]).sample(frac=1.0, random_state=random_seed).reset_index(drop=True)
    print(f"[*] Sampled {len(combined)} records ({n_safe} Safe, {n_phish} Phishing)")

    records: List[Dict[str, Any]] = []
    texts_for_tfidf: List[str] = []

    for idx, row in combined.iterrows():
        raw_text = str(row["Email Text"])
        label_raw = str(row["Email Type"]).strip()
        is_phishing = label_raw == "Phishing Email"
        
        # Clean text snippet
        clean_snippet = re.sub(r"\s+", " ", raw_text).strip()
        snippet_200 = clean_snippet[:220] + ("..." if len(clean_snippet) > 220 else "")
        
        # Determine category / MITRE tactic
        if is_phishing:
            rec_id = f"TTP-DATASET-PHISH-{idx:05d}"
            # Extract basic intent heuristic for metadata
            lower_text = raw_text.lower()
            if any(k in lower_text for k in ["password", "verify", "account", "login", "credentials", "suspended", "blocked"]):
                title = "Credential Harvesting & Account Security Pretext (Dataset Phish)"
                mitre_id = "T1566.002"
                tactic = "Initial Access / Credential Harvesting"
                severity = "HIGH"
                playbook = "Quarantine message immediately. Defang embedded links and force credential rotation."
            elif any(k in lower_text for k in ["invoice", "payment", "wire", "transfer", "bank", "usd", "dollar", "money"]):
                title = "Financial Transaction & Wire Fraud Lure (Dataset Phish)"
                mitre_id = "T1566.001"
                tactic = "Initial Access / Financial Fraud"
                severity = "CRITICAL"
                playbook = "Quarantine message. Verify sender out-of-band via official accounting channels."
            elif any(k in lower_text for k in ["gift", "winner", "prize", "congratulations", "free", "lottery"]):
                title = "Promotional Scam & Lure (Dataset Phish)"
                mitre_id = "T1566"
                tactic = "Social Engineering / Lure"
                severity = "HIGH"
                playbook = "Quarantine message and block sender domain."
            else:
                title = "Social Engineering Adversary Campaign (Dataset Phish)"
                mitre_id = "T1566"
                tactic = "Initial Access / Phishing"
                severity = "HIGH"
                playbook = "Quarantine email from active mailbox and inspect links."
        else:
            rec_id = f"BASELINE-SAFE-{idx:05d}"
            title = "Verified Legitimate Communication Baseline (Dataset Safe)"
            mitre_id = "None"
            tactic = "Legitimate Business Baseline"
            severity = "SAFE"
            playbook = "Deliver normally to recipient inbox."

        # Extract top keywords
        words = [w.lower() for w in re.findall(r"\b[a-zA-Z]{4,15}\b", raw_text) if w.lower() not in {"this", "that", "with", "from", "have", "will", "your", "they", "been"}]
        top_kws = list(dict.fromkeys(words))[:8]

        record = {
            "id": rec_id,
            "title": title,
            "mitre_id": mitre_id,
            "tactic": tactic,
            "severity": severity,
            "is_phishing": is_phishing,
            "email_type": label_raw,
            "text_snippet": snippet_200,
            "keywords": top_kws,
            "recommended_playbook": playbook
        }
        records.append(record)
        texts_for_tfidf.append(clean_snippet)

    print(f"[*] Fitting TF-IDF Vectorizer on 10,000 documents...")
    vectorizer = TfidfVectorizer(
        max_features=25000,
        stop_words="english",
        ngram_range=(1, 2),
        sublinear_tf=True,
        min_df=2
    )
    tfidf_matrix = vectorizer.fit_transform(texts_for_tfidf)
    
    payload = {
        "vectorizer": vectorizer,
        "tfidf_matrix": tfidf_matrix,
        "records": records,
        "total_records": len(records),
        "safe_count": n_safe,
        "phishing_count": n_phish,
        "created_at": time.time()
    }
    
    print(f"[*] Saving serialized RAG index to {out_pickle}...")
    with open(out_pickle, "wb") as f:
        pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
        
    duration = time.time() - t0
    file_size_mb = os.path.getsize(out_pickle) / (1024 * 1024)
    print(f"[OK] Successfully built 10k RAG Knowledge Base in {duration:.2f}s ({file_size_mb:.2f} MB)")
    return out_pickle

if __name__ == "__main__":
    build_10k_rag_knowledge_base()
