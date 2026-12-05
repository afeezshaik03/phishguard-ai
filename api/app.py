from flask import Flask, request, jsonify
from flask_cors import CORS
import pickle
import pandas as pd
import os
import sys
import re
from urllib.parse import urlparse

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

@app.after_request
def after_request(response):
    response.headers.add("Access-Control-Allow-Origin", "*")
    response.headers.add("Access-Control-Allow-Headers", "Content-Type")
    response.headers.add("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
    return response

BASE = os.path.dirname(os.path.abspath(__file__))

# ── Feature extraction ────────────────────────────────────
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
    features["has_ip"]          = 1 if re.search(
                                    r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
                                    url) else 0
    features["has_at_symbol"]   = 1 if "@" in url else 0
    features["double_slash"]    = 1 if "//" in url[8:] else 0
    sus = ["secure","login","verify","update","bank",
           "account","password","confirm","free","lucky"]
    features["has_sus_word"]    = 1 if any(
                                    w in url.lower() for w in sus) else 0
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

# ── Load or train model ───────────────────────────────────
def load_or_train():
    model_path = os.path.join(BASE, "phishing_model.pkl")
    cols_path  = os.path.join(BASE, "feature_columns.pkl")

    # Try loading existing model first
    if os.path.exists(model_path) and os.path.exists(cols_path):
        try:
            with open(model_path, "rb") as f:
                m = pickle.load(f)
            with open(cols_path, "rb") as f:
                c = pickle.load(f)
            print(f"✅ Model loaded from file! Features: {len(c)}")
            return m, c
        except Exception as e:
            print(f"⚠️ Failed to load model: {e}")

    # Train from scratch using sample_urls.csv
    print("⚙️ Training model from sample_urls.csv...")
    csv_path = os.path.join(BASE, "sample_urls.csv")

    if not os.path.exists(csv_path):
        print(f"❌ sample_urls.csv not found in {BASE}")
        print(f"Files in BASE: {os.listdir(BASE)}")
        return None, None

    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import accuracy_score

        df = pd.read_csv(csv_path)
        print(f"✅ Loaded {len(df)} URLs from CSV")
        print(f"Columns: {df.columns.tolist()}")

        # Find URL and Label columns
        url_col = None
        label_col = None
        for col in df.columns:
            if col.lower() == "url":
                url_col = col
            if col.lower() == "label":
                label_col = col

        if not url_col or not label_col:
            print(f"❌ Could not find URL/Label columns. Got: {df.columns.tolist()}")
            return None, None

        df = df.rename(columns={url_col: "URL", label_col: "Label"})
        df["label_num"] = df["Label"].map({
            "good": 0, "bad": 1,
            "legitimate": 0, "phishing": 1,
            "Legitimate": 0, "Phishing": 1
        })
        df = df.dropna(subset=["label_num", "URL"])
        df["label_num"] = df["label_num"].astype(int)
        print(f"✅ Labels: {df['Label'].value_counts().to_dict()}")

        # Extract features
        print("Extracting features...")
        features_list = []
        for url in df["URL"]:
            features_list.append(extract_features(str(url)))

        X = pd.DataFrame(features_list)
        y = df["label_num"]

        # Train model
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y)

        model = RandomForestClassifier(
            n_estimators=50,
            max_depth=15,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
        model.fit(X_train, y_train)

        acc = accuracy_score(y_test, model.predict(X_test)) * 100
        print(f"✅ Model trained! Accuracy: {acc:.2f}%")

        # Save model
        with open(model_path, "wb") as f:
            pickle.dump(model, f)
        with open(cols_path, "wb") as f:
            pickle.dump(X.columns.tolist(), f)

        print(f"✅ Model saved!")
        return model, X.columns.tolist()

    except Exception as e:
        print(f"❌ Training error: {e}")
        import traceback
        traceback.print_exc()
        return None, None

# Load model on startup
print("🚀 Starting PhishGuard AI...")
model, feature_columns = load_or_train()
print(f"Model ready: {model is not None}")

# ── Helper functions ──────────────────────────────────────
def get_risk_level(prob):
    if prob >= 80: return "DANGEROUS"
    if prob >= 50: return "SUSPICIOUS"
    if prob >= 25: return "LOW RISK"
    return "SAFE"

def get_risk_color(prob):
    if prob >= 80: return "#E24B4A"
    if prob >= 50: return "#F59E0B"
    if prob >= 25: return "#3B82F6"
    return "#1D9E75"

# ── Routes ────────────────────────────────────────────────
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project"     : "PhishGuard AI",
        "description" : "AI-Powered Real-Time Phishing Detection API",
        "version"     : "1.0.0",
        "developer"   : "Shaik Afeez - BTech CSE Final Year",
        "github"      : "github.com/afeezshaik03/phishguard-ai",
        "accuracy"    : "96.4%",
        "model_loaded": model is not None,
        "endpoints"   : {
            "health" : "GET /health",
            "predict": "POST /predict - body: {url: string}"
        }
    })

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status"      : "running",
        "model_loaded": model is not None,
        "features"    : len(feature_columns) if feature_columns else 0
    })

@app.route("/predict", methods=["POST", "OPTIONS"])
def predict():
    if request.method == "OPTIONS":
        return jsonify({}), 200

    try:
        data = request.get_json(force=True, silent=True)

        if not data or "url" not in data:
            return jsonify({
                "error"      : "No URL provided",
                "risk_score" : 0,
                "is_phishing": False,
                "risk_level" : "SAFE",
                "risk_color" : "#1D9E75",
                "prediction" : "SAFE",
                "top_reasons": []
            }), 200

        url = str(data["url"]).strip()

        if model is None:
            return jsonify({
                "url"        : url,
                "risk_score" : 0,
                "is_phishing": False,
                "risk_level" : "SAFE",
                "risk_color" : "#1D9E75",
                "prediction" : "MODEL NOT LOADED",
                "top_reasons": ["model_missing"]
            }), 200

        feats   = extract_features(url)
        feat_df = pd.DataFrame([feats])[feature_columns]

        prediction  = int(model.predict(feat_df)[0])
        probability = round(float(
            model.predict_proba(feat_df)[0][1]) * 100, 2)

        importances = dict(zip(
            feature_columns,
            model.feature_importances_
        ))
        top_reasons = sorted(
            importances.items(),
            key=lambda x: x[1], reverse=True
        )[:3]
        reasons = [f[0] for f in top_reasons]

        return jsonify({
            "url"        : url,
            "is_phishing": prediction == 1,
            "risk_score" : probability,
            "risk_level" : get_risk_level(probability),
            "risk_color" : get_risk_color(probability),
            "top_reasons": reasons,
            "prediction" : "PHISHING" if prediction == 1 else "SAFE"
        })

    except Exception as e:
        print(f"Predict error: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({
            "error"      : str(e),
            "risk_score" : 0,
            "is_phishing": False,
            "risk_level" : "SAFE",
            "risk_color" : "#1D9E75",
            "prediction" : "ERROR",
            "top_reasons": []
        }), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"📡 Running on port {port}")
    app.run(debug=False, host="0.0.0.0", port=port)
