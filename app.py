"""Flask app: paste a URL, get a phishing verdict with reasons."""
import json
import os

import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request

from features import FEATURE_NAMES, explain, extract

app = Flask(__name__)
MODEL_PATH = "model.joblib"
model = joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None
metrics = {}
if os.path.exists("metrics.json"):
    with open("metrics.json") as fh:
        metrics = json.load(fh)


def verdict_for(p: float):
    if p >= 0.70:
        return "phishing", "Likely phishing"
    if p >= 0.40:
        return "suspicious", "Suspicious"
    return "safe", "Looks legitimate"


@app.get("/")
def index():
    return render_template("index.html", accuracy=metrics.get("accuracy"))


@app.post("/api/scan")
def scan():
    if model is None:
        return jsonify(error="Model not found. Run: python train.py"), 503
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify(error="Enter a URL to scan."), 400
    if len(url) > 2048 or any(c.isspace() for c in url):
        return jsonify(error="That does not look like a single valid URL."), 400

    proba = float(model.predict_proba(pd.DataFrame([extract(url)], columns=FEATURE_NAMES))[0][1])
    key, label = verdict_for(proba)
    return jsonify(url=url, score=round(proba * 100, 1), verdict=key, label=label, reasons=explain(url))


if __name__ == "__main__":
    app.run(debug=True)
