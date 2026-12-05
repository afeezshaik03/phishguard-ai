import pandas as pd
import numpy as np
import pickle
import os
import re
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

print("🚀 Starting model training on Railway...")

# Download dataset directly from PhishTank (free, no login)
import urllib.request

DATASET_URL = "https://raw.githubusercontent.com/afeezshaik03/phishguard-ai/main/sample_urls.csv"
BASE = os.path.dirname(os.path.abspath(__file__))

def extract_features(url):
    url = str(url)
    features = {}
    features["url_length"]      = len(url)
    features["count_dots"]      = url.count(".")
    features["count_hyphens"]   = url.count("-")
    features["count_slash"]     = url.count("/")
    features["count_question"]  = url.count("?")
    features["count_equal"]     = url.count("=")
    features["count_at"]        = url.count("@")
    features["count_digits"]    = sum(c.isdigit() for c in url)
    features["count_special"]   = len(re.findall(r'[^a-zA-Z0-9]', url))
    features["has_https"]       = 1 if url.startswith("https") else 0
    features["has_ip"]          = 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0
    features["has_at_symbol"]   = 1 if "@" in url else 0
    features["double_slash"]    = 1 if "//" in url[8:] else 0
    sus = ["secure","login","verify","update","bank","account","password","confirm","free","lucky"]
    features["has_sus_word"]    = 1 if any(w in url.lower() for w in sus) else 0
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        features["domain_length"]    = len(domain)
        features["count_subdomains"] = max(domain.count(".") - 1, 0)
        features["path_length"]      = len(parsed.path)
        features["has_port"]         = 1 if ":" in domain else 0
        features["query_length"]     = len(parsed.query)
    except:
        features["domain_length"]    = 0
        features["count_subdomains"] = 0
        features["path_length"]      = 0
        features["has_port"]         = 0
        features["query_length"]     = 0
    features["digit_ratio"]   = features["count_digits"] / max(len(url), 1)
    features["special_ratio"] = features["count_special"] / max(len(url), 1)
    return features

def train():
    csv_path = os.path.join(BASE, "sample_urls.csv")
    if not os.path.exists(csv_path):
        print("❌ sample_urls.csv not found!")
        return None, None

    df = pd.read_csv(csv_path)
    print(f"✅ Loaded {len(df)} URLs")

    # Handle different column names
    url_col   = [c for c in df.columns if c.lower() == "url"][0]
    label_col = [c for c in df.columns if c.lower() == "label"][0]
    df = df.rename(columns={url_col:"URL", label_col:"Label"})
    df["label_num"] = df["Label"].map({"good":0,"bad":1,"legitimate":0,"phishing":1})
    df = df.dropna(subset=["label_num","URL"])

    print("Extracting features...")
    features_list = [extract_features(str(url)) for url in df["URL"]]
    X = pd.DataFrame(features_list)
    y = df["label_num"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)

    print("Training Random Forest...")
    model = RandomForestClassifier(
        n_estimators=50,
        max_depth=15,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    acc = accuracy_score(y_test, model.predict(X_test)) * 100
    print(f"✅ Accuracy: {acc:.2f}%")

    model_path = os.path.join(BASE, "phishing_model.pkl")
    cols_path  = os.path.join(BASE, "feature_columns.pkl")

    with open(model_path, "wb") as f:
        pickle.dump(model, f)
    with open(cols_path, "wb") as f:
        pickle.dump(X.columns.tolist(), f)

    size = os.path.getsize(model_path) / (1024*1024)
    print(f"✅ Model saved! Size: {size:.1f}MB")
    print(f"✅ Accuracy: {acc:.2f}%")
    return model, X.columns.tolist()

if __name__ == "__main__":
    train()
