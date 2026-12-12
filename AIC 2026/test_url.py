
import joblib
import pandas as pd

model = joblib.load("models/url_model.pkl")

numeric_features = [
    "url_len",
    "num_dots",
    "num_subdomains",
    "has_ip",
    "has_at",
    "suspicious_tld"
]

categorical_features = ["tld"]

def predict_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    from urllib.parse import urlparse

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    parts = hostname.split(".")

    tld = parts[-1] if len(parts) > 1 else "unknown"

    try:
        ip_present = float(
            all(part.isdigit() for part in hostname.split("."))
            and len(hostname.split(".")) == 4
        )
    except Exception:
        ip_present = 0.0

    row = pd.DataFrame([{
        "url_norm": url,
        "url_len": len(url),
        "num_dots": url.count("."),
        "num_subdomains": max(len(parts) - 2, 0),
        "has_ip": ip_present,
        "has_at": float("@" in url),
        "suspicious_tld": 0.0,
        "tld": tld
    }])

    prediction = model.predict(row)[0]

    print("\nURL:", url)
    print("Ket qua:", prediction)

    if prediction == "phishing":
        print("Canh bao: Link co dau hieu lua dao.")
    else:
        print("Ket qua: Link duoc mo hinh xep loai la lanh tinh.")

print("===== KIEM THU MO HINH URL =====")

predict_url("https://www.google.com")
predict_url("http://nhantienquoctej13.vercel.app")
predict_url("https://www.wikipedia.org")
