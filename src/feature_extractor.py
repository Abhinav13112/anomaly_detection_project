import os
import pickle
import re
import numpy as np
import pandas as pd
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder

TOKEN_RE = re.compile(r"[a-zA-Z_]{2,}")
SPECIAL_CHAR_RE = re.compile(r"['\"=;\-\?%<>]")

RISK_TERMS = {
    "failed", "failure", "failures", "error", "errors", "denied", "forbidden",
    "unauthorized", "invalid", "timeout", "exceeded", "killed", "oom", "memory",
    "union", "select", "insert", "drop", "exec", "shadow", "passwd", "root",
    "exception", "critical", "malformed", "rejected", "refused", "cleared",
    "attack", "overflow", "crash", "unavailable",
}


class FeatureExtractor:
    """Extracts dense numerical + LSA text features for Isolation Forest anomaly detection."""

    def __init__(self, models_dir="models"):
        self.models_dir = models_dir
        self.vectorizer = TfidfVectorizer(
            max_features=120,
            ngram_range=(1, 2),
            token_pattern=r"(?u)\b[a-zA-Z_]{2,}\b",
        )
        self.encoder = OneHotEncoder(sparse_output=False, handle_unknown="ignore")
        self.svd = TruncatedSVD(n_components=6, random_state=42)
        self.is_v2_pipeline = True

    def fit(self, df):
        """Fits TF-IDF vectorizer, TruncatedSVD reducer, and status OneHotEncoder."""
        if df.empty:
            raise ValueError("Cannot fit FeatureExtractor on an empty DataFrame.")

        msgs = df["message"].fillna("").astype(str)
        print("Fitting TF-IDF vectorizer and LSA components...")
        tfidf_mat = self.vectorizer.fit_transform(msgs)
        n_comp = min(6, max(1, tfidf_mat.shape[1] - 1), max(1, tfidf_mat.shape[0] - 1))
        if n_comp != self.svd.n_components:
            self.svd = TruncatedSVD(n_components=n_comp, random_state=42)
        self.svd.fit(tfidf_mat)

        print("Fitting OneHotEncoder for status codes...")
        status_codes = df["status_code"].values.reshape(-1, 1)
        self.encoder.fit(status_codes)
        self.is_v2_pipeline = True

    def transform(self, df):
        """Transforms preprocessed log DataFrame into a numerical feature matrix."""
        if df.empty:
            return np.empty((0, 14))

        msgs = df["message"].fillna("").astype(str)

        # Backward compatibility if legacy 30-feature models without svd.pkl are loaded
        if not self.is_v2_pipeline:
            message_features = self.vectorizer.transform(msgs).toarray()
            status_codes = df["status_code"].values.reshape(-1, 1)
            status_features = self.encoder.transform(status_codes)
            hour_feature = df["hour"].values.reshape(-1, 1)
            day_feature = df["day_of_week"].values.reshape(-1, 1)
            return np.hstack((message_features, status_features, hour_feature, day_feature))

        lsa_features = self.svd.transform(self.vectorizer.transform(msgs))
        st_vals = pd.to_numeric(df["status_code"], errors="coerce").fillna(0).astype(int).values

        is_client_err = ((st_vals >= 400) & (st_vals < 500)).astype(float).reshape(-1, 1)
        is_auth_err = np.isin(st_vals, [401, 403]).astype(float).reshape(-1, 1)
        is_server_err = (st_vals >= 500).astype(float).reshape(-1, 1)
        status_bucket = np.where(st_vals == 0, 0.4, (st_vals // 100) / 5.0).reshape(-1, 1)

        risk_scores = []
        for msg in msgs:
            m_low = msg.lower()
            toks = set(TOKEN_RE.findall(m_low))
            hits = len(toks & RISK_TERMS)
            if "not allowed" in m_low or "or 1=1" in m_low or "'1'='1" in m_low:
                hits += 1
            risk_scores.append(min(hits / 3.0, 1.5))
        risk_arr = np.array(risk_scores).reshape(-1, 1)

        msg_len_norm = np.clip(msgs.str.len().values / 100.0, 0, 2.0).reshape(-1, 1)
        special_density = (
            msgs.apply(lambda m: len(SPECIAL_CHAR_RE.findall(m))).values
            / np.maximum(msgs.str.len().values, 1)
        ).reshape(-1, 1)
        hour_norm = (df["hour"].values / 23.0).reshape(-1, 1)

        return np.hstack((
            is_client_err,
            is_auth_err,
            is_server_err,
            status_bucket,
            risk_arr,
            msg_len_norm,
            special_density,
            hour_norm,
            lsa_features,
        ))

    def get_row_signals(self, message: str, status_code: int) -> dict:
        """Extracts human-readable feature signals for a single log record (for XAI)."""
        m_str = str(message or "")
        m_low = m_str.lower()
        toks = set(TOKEN_RE.findall(m_low))
        matched_risk_terms = sorted(toks & RISK_TERMS)
        if "not allowed" in m_low:
            matched_risk_terms.append("not allowed")
        if "or 1=1" in m_low or "'1'='1" in m_low:
            matched_risk_terms.append("sql boolean tautology")

        # Top weighted TF-IDF terms in this message
        top_tfidf_terms = []
        try:
            vec_row = self.vectorizer.transform([m_str])
            if vec_row.nnz > 0:
                feature_names = self.vectorizer.get_feature_names_out()
                pairs = sorted(
                    zip(vec_row.indices, vec_row.data),
                    key=lambda x: x[1],
                    reverse=True,
                )
                top_tfidf_terms = [feature_names[idx] for idx, _ in pairs[:4]]
        except Exception:
            top_tfidf_terms = []

        special_count = len(SPECIAL_CHAR_RE.findall(m_str))
        special_ratio = round(special_count / max(len(m_str), 1), 3)

        return {
            "matched_risk_terms": matched_risk_terms,
            "top_tfidf_terms": top_tfidf_terms,
            "special_char_count": special_count,
            "special_char_ratio": special_ratio,
            "status_code": int(status_code),
            "message_length": len(m_str),
        }

    def extract_features(self, df):
        """Legacy helper for fit-and-transform."""
        self.fit(df)
        return self.transform(df)

    def save(self):
        """Saves fitted vectorizer, encoder, and SVD reducer to disk."""
        os.makedirs(self.models_dir, exist_ok=True)
        with open(os.path.join(self.models_dir, "vectorizer.pkl"), "wb") as f:
            pickle.dump(self.vectorizer, f)
        with open(os.path.join(self.models_dir, "encoder.pkl"), "wb") as f:
            pickle.dump(self.encoder, f)
        with open(os.path.join(self.models_dir, "svd.pkl"), "wb") as f:
            pickle.dump(self.svd, f)
        print(f"Feature extractor components saved to {self.models_dir}/")

    def load(self):
        """Loads fitted transformers from disk."""
        vectorizer_path = os.path.join(self.models_dir, "vectorizer.pkl")
        encoder_path = os.path.join(self.models_dir, "encoder.pkl")
        svd_path = os.path.join(self.models_dir, "svd.pkl")

        if not os.path.exists(vectorizer_path) or not os.path.exists(encoder_path):
            raise FileNotFoundError(
                f"Fitted model files not found in {self.models_dir}/. Please run training first."
            )

        with open(vectorizer_path, "rb") as f:
            self.vectorizer = pickle.load(f)
        with open(encoder_path, "rb") as f:
            self.encoder = pickle.load(f)
        if os.path.exists(svd_path):
            with open(svd_path, "rb") as f:
                self.svd = pickle.load(f)
            self.is_v2_pipeline = True
        else:
            self.is_v2_pipeline = False

        print(f"Feature extractor components loaded from {self.models_dir}/")
