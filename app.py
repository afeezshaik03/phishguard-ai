import os, pickle, sys
import pandas as pd
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

@app.after_request
def after_request(response):
    response.headers.add("Access-Control-Allow-Origin", "*")
    response.headers.add("Access-Control-Allow-Headers", "Content-Type")
    response.headers.add("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
    return response

BASE = os.path.dirname(os.path.abspath(__file__))

# Auto-train if model not found
def load_or_train():
    model_path = os.path.join(BASE, "phishing_model.pkl")
    cols_path  = os.path.join(BASE, "feature_columns.pkl")
    
    if not os.path.exists(model_path):
        print("⚙️ Model not found — training now...")
        try:
            import train_model
            m, c = train_model.train()
            if m: return m, c
        except Exception as e:
            print(f"Training failed: {e}")
        return None, None
    
    with open(model_path, "rb") as f:
        m = pickle.load(f)
    with open(cols_path, "rb") as f:
        c = pickle.load(f)
    print(f"✅ Model loaded! Features: {len(c)}")
    return m, c

model, feature_columns = load_or_train()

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

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "running",
        "model_loaded": model is not None,
        "features": len(feature_columns) if feature_columns else 0
    })

@app.route("/predict", methods=["POST", "OPTIONS"])
def predict():
    if request.method == "OPTIONS":
        return jsonify({}), 200
    
    try:
        data = request.get_json(force=True, silent=True)
        
        if not data or "url" not in data:
            return jsonify({
                "error": "No URL",
                "risk_score": 0,
                "is_phishing": False,
                "risk_level": "SAFE",
                "risk_color": "#1D9E75",
                "prediction": "SAFE",
                "top_reasons": []
            }), 200
        
        url = str(data["url"]).strip()
        
        if model is None:
            return jsonify({
                "url": url,
                "risk_score": 0,
                "is_phishing": False,
                "risk_level": "SAFE",
                "risk_color": "#1D9E75",
                "prediction": "MODEL NOT LOADED",
                "top_reasons": ["model_missing"]
            }), 200
        
        from features import extract_features
        feats   = extract_features(url)
        feat_df = pd.DataFrame([feats])[feature_columns]
        
        prediction  = int(model.predict(feat_df)[0])
        probability = round(float(model.predict_proba(feat_df)[0][1]) * 100, 2)
        
        importances = dict(zip(feature_columns, model.feature_importances_))
        top_reasons = sorted(importances.items(), key=lambda x: x[1], reverse=True)[:3]
        reasons = [f[0] for f in top_reasons]
        
        from database import log_threat
        log_threat(url=url, risk_score=probability,
                   risk_level=get_risk_level(probability),
                   is_phishing=prediction == 1,
                   top_reasons=str(reasons))
        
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
        print(f"Predict error: {e}")
        return jsonify({
            "error": str(e),
            "risk_score": 0,
            "is_phishing": False,
            "risk_level": "SAFE",
            "risk_color": "#1D9E75",
            "prediction": "ERROR",
            "top_reasons": []
        }), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"🚀 Starting PhishGuard AI on port {port}")
    app.run(debug=False, host="0.0.0.0", port=port)
