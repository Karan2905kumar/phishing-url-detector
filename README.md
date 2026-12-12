# Phishing URL Detector

A machine-learning tool that classifies a URL as **legitimate**, **suspicious** or **phishing** and explains why.
Built with Python, scikit-learn (Random Forest) and Flask.

The scanner only analyses the URL *text*. It never visits the link, so it is safe to test with real phishing URLs.

## How it works

1. `features.py` turns a URL into 23 numeric features: length, dots and hyphens, digit ratio, number of subdomains,
   raw IP address, `@` trick, HTTPS, risky TLDs, URL shorteners, suspicious keywords (login, verify...), brand names
   used on someone else's domain, host entropy, and more.
2. `train.py` trains a Random Forest on `data/urls.csv`, prints precision/recall/confusion matrix, and saves `model.joblib`.
3. `app.py` loads the model and serves a web page plus a JSON API (`POST /api/scan`).
4. `explain()` in `features.py` gives plain-language reasons next to the score.

## Run it

```bash
python -m venv venv
venv\Scripts\activate          # Windows   (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python train.py                # creates synthetic data if data/urls.csv is missing, then trains
python app.py                  # open http://127.0.0.1:5000
```

API example:

```bash
curl -X POST http://127.0.0.1:5000/api/scan -H "Content-Type: application/json" -d "{\"url\": \"http://paypal.verify-account.tk/signin\"}"
```

## IMPORTANT: use a real dataset

`make_dataset.py` generates **synthetic** URLs so the project runs immediately. Accuracy on synthetic data is
inflated and must not be reported as real performance. Replace `data/urls.csv` with real data (columns `url,label`,
1 = phishing, 0 = legitimate), then run `python train.py` again. Good sources:

- PhishTank or OpenPhish feeds for phishing URLs
- Tranco top-sites list for legitimate URLs
- Kaggle: "Phishing Site URLs" and similar labelled datasets (map their labels to 1/0)

## Ideas to extend it (good for viva and report)

- Add features: domain age (WHOIS), DNS records, Google Safe Browsing lookup
- Compare Random Forest vs Logistic Regression vs XGBoost
- Add a browser extension that calls `/api/scan`
- Add a scan history table with SQLite
- Handle class imbalance and show a ROC curve

## Limitations

URL-only analysis cannot see page content, so well-crafted phishing on a clean-looking domain can slip through,
and unusual legitimate URLs can be flagged. Treat the result as a first filter.
