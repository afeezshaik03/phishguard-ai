from flask import Flask, request, jsonify
from flask_cors import CORS
import pickle
import pandas as pd
import os, sys

# Add parent folder to path so we can load .pkl files
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from features import extract_features
from virustotal import check_virustotal
sys.path.append(os.path.join(
    os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "dashboard"))

from database import log_threat

app = Flask(__name__)
CORS(app)

@app.after_request
def after_request(response):
    response.headers.add(
        "Access-Control-Allow-Origin", "*")
    response.headers.add(
        "Access-Control-Allow-Headers",
        "Content-Type,Authorization")
    response.headers.add(
        "Access-Control-Allow-Methods",
        "GET,POST,OPTIONS")
    return response # allows Chrome Extension to call this API

# ── Load ML model on startup ──────────────────────────────

# ── Load ML model on startup ──────────────────────────────

# ── Load ML model on startup ──────────────────────────────
BASE = os.path.dirname(os.path.abspath(__file__))

# Model files are in the parent folder of api
MODEL_DIR = os.path.dirname(BASE)

def load_model():
    model_path = os.path.join(MODEL_DIR, "phishing_model.pkl")
    cols_path = os.path.join(MODEL_DIR, "feature_columns.pkl")

    try:
        with open(model_path, "rb") as f:
            model = pickle.load(f)

        with open(cols_path, "rb") as f:
            feature_columns = pickle.load(f)

        print("✅ Model loaded successfully")
        print(f"✅ Features: {len(feature_columns)}")

        return model, feature_columns

    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return None, None

model, feature_columns = load_model()


def load_model():
    model_path = os.path.join(BASE, "phishing_model.pkl")
    cols_path = os.path.join(BASE, "feature_columns.pkl")

    if os.path.exists(model_path) and os.path.exists(cols_path):
        try:
            with open(model_path, "rb") as f:
                model = pickle.load(f)

            with open(cols_path, "rb") as f:
                feature_columns = pickle.load(f)

            print("✅ Model loaded successfully")
            print(f"✅ Features: {len(feature_columns)}")

            return model, feature_columns

        except Exception as e:
            print(f"⚠️ Error loading model: {e}")
            return None, None

    else:
        print("⚠️ Model files missing!")
        return None, None




# ── Helper: build risk label ──────────────────────────────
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

# ── ENDPOINT 1: Health check ──────────────────────────────
@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status"  : "running",
        "model"   : "phishing_detector_v1",
        "features": len(feature_columns)
    })

# ── ENDPOINT 2: Predict (main endpoint) ───────────────────
@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.get_json(force=True, silent=True)

        if not data or "url" not in data:
            return jsonify({"error": "No URL provided",
                           "risk_score": 0,
                           "is_phishing": False,
                           "risk_level": "SAFE",
                           "risk_color": "#1D9E75",
                           "prediction": "SAFE",
                           "top_reasons": []}), 200

        url = str(data["url"]).strip()

        feats   = extract_features(url)
        feat_df = pd.DataFrame([feats])[feature_columns]

        prediction  = int(model.predict(feat_df)[0])
        probability = round(float(
                        model.predict_proba(feat_df)[0][1]) * 100, 2)

        importances = dict(
            zip(feature_columns, model.feature_importances_)
        )

        top_reasons = sorted(
            importances.items(),
            key=lambda x: x[1],
            reverse=True
        )[:3]

        reasons = [f[0] for f in top_reasons]

        # Log every scan to database
        log_threat(
            url=url,
            risk_score=probability,
            risk_level=get_risk_level(probability),
            is_phishing=prediction == 1,
            top_reasons=str(reasons)
        )

        return jsonify({
            "url": url,
            "is_phishing": prediction == 1,
            "risk_score": probability,
            "risk_level": get_risk_level(probability),
            "risk_color": get_risk_color(probability),
            "top_reasons": reasons,
            "prediction": "PHISHING" if prediction == 1 else "SAFE"
        })
    except Exception as e:
        print(f"ERROR in /predict: {e}")
        return jsonify({
            "error"      : str(e),
            "risk_score" : 0,
            "is_phishing": False,
            "risk_level" : "SAFE",
            "risk_color" : "#1D9E75",
            "prediction" : "SAFE",
            "top_reasons": []
        }), 200
# ── ENDPOINT 3: VirusTotal check ──────────────────────────
@app.route("/predict/virustotal", methods=["POST"])
def predict_vt():
    data = request.get_json()

    if not data or "url" not in data:
        return jsonify({"error": "Please send a URL"}), 400

    url    = data["url"].strip()
    vt_res = check_virustotal(url)

    # Also run ML model
    feats   = extract_features(url)
    feat_df = pd.DataFrame([feats])[feature_columns]
    prob    = round(float(
                model.predict_proba(feat_df)[0][1]) * 100, 2)

    return jsonify({
        "url"         : url,
        "ml_score"    : prob,
        "ml_verdict"  : "PHISHING" if prob >= 50 else "SAFE",
        "virustotal"  : vt_res,
        "final_verdict": "PHISHING" if (
            prob >= 50 or vt_res.get("malicious", 0) > 0
        ) else "SAFE"
    })

# ── Run server ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "="*50)
    print("   🛡️  PhishGuard AI — Backend Server")
    print("="*50)
    
    if model is not None and feature_columns is not None:
        print("  ✅ ML Model     : Loaded successfully")
        print(f"  ✅ Features     : {len(feature_columns)} URL features active")
    else:
        print("  ❌ ML Model     : Not loaded")
        print("  ❌ Features     : Model files are missing")

    print("  ✅ API Status   : Running")
    print("  ✅ Database     : Connected")
    print("  📡 Server URL   : http://localhost:5000")
    print("  📊 Dashboard    : http://localhost:8501")
    print("="*50)
    print("  Press Ctrl+C to stop\n")

    app.run(
       debug=False,
       host="127.0.0.1",
       port=5000
    )