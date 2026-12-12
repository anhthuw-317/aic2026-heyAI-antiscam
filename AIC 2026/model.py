
import joblib
import pandas as pd

from pathlib import Path
from urllib.parse import urlparse

# =====================================
# 1. DUONG DAN CAC MO HINH
# =====================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

sms_model = joblib.load(MODEL_DIR / "sms_model.pkl")
sms_vectorizer = joblib.load(MODEL_DIR / "sms_vectorizer.pkl")
url_model = joblib.load(MODEL_DIR / "url_model.pkl")
url_suspicious_tlds = joblib.load(
    MODEL_DIR / "url_suspicious_tlds.pkl"
)

# =====================================
# 2. CAC DAC TRUNG URL
# =====================================


def extract_url_features(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    parts = hostname.split(".")

    tld = parts[-1] if len(parts) > 1 else "unknown"

    ip_present = (
        len(parts) == 4
        and all(part.isdigit() for part in parts)
    )

    # Danh sach TLD duoc danh dau suspicious trong tap train
    suspicious_tlds = {
        "buzz", "cc", "click", "icu", "info",
        "online", "shop", "top", "vip", "xyz"
    }

    suspicious_tld = float(tld.lower() in suspicious_tlds)

    return pd.DataFrame([{
        "url_norm": url,
        "url_len": len(url),
        "num_dots": url.count("."),
        "num_subdomains": max(len(parts) - 2, 0),
        "has_ip": float(ip_present),
        "has_at": float("@" in url),
        "suspicious_tld": suspicious_tld,
        "tld": tld
    }])


# =====================================
# 3. XAC DINH MUC DO RUI RO
# =====================================

def get_risk_level(risk_score):
    if risk_score < 40:
        return "An toàn"
    elif risk_score < 70:
        return "Nghi ngờ"
    else:
        return "Nguy hiểm"


# =====================================
# 4. HAM DU DOAN CHUNG
# =====================================

def predict(noi_dung, loai):

    if not isinstance(noi_dung, str) or not noi_dung.strip():
        raise ValueError("Noi dung khong duoc de trong.")

    noi_dung = noi_dung.strip()
    loai = loai.strip().lower() if isinstance(loai, str) else loai

    # ---------------------------------
    # A. PHAN LOAI TIN NHAN SMS
    # ---------------------------------

    if loai == "tin_nhan":

        X = sms_vectorizer.transform([noi_dung.lower()])

        prediction = sms_model.predict(X)[0]
        probabilities = sms_model.predict_proba(X)[0]

        spam_index = list(sms_model.classes_).index(1)
        spam_probability = probabilities[spam_index]

        risk_score = round(spam_probability * 100)
        level = get_risk_level(risk_score)

        if prediction == 1:
            prediction_label = "spam"
            reasons = [
                "Tin nhắn có đặc điểm tương đồng với dữ liệu SPAM.",
                f"Xác suất SPAM do mô hình ước lượng: {risk_score}%."
            ]
            recommendation = (
                "Không nhấn vào liên kết đáng ngờ hoặc cung cấp "
                "thông tin cá nhân. Hãy xác minh người gửi qua "
                "kênh chính thức."
            )
        else:
            prediction_label = "ham"
            reasons = [
                "Tin nhắn được mô hình phân loại là HAM.",
                f"Xác suất SPAM do mô hình ước lượng: {risk_score}%."
            ]
            recommendation = (
                "Vẫn nên kiểm tra người gửi và nội dung trước "
                "khi thực hiện giao dịch."
            )

        return {
            "prediction": prediction_label,
            "risk_score": risk_score,
            "level": level,
            "reasons": reasons,
            "recommendation": recommendation
        }

    # ---------------------------------
    # B. PHAN LOAI URL
    # ---------------------------------

    elif loai == "link":

        features = extract_url_features(noi_dung)

        prediction = url_model.predict(features)[0]
        probabilities = url_model.predict_proba(features)[0]

        phishing_index = list(url_model.classes_).index("phishing")
        phishing_probability = probabilities[phishing_index]

        risk_score = round(phishing_probability * 100)
        level = get_risk_level(risk_score)

        if prediction == "phishing":
            prediction_label = "phishing"
            reasons = [
                "Đặc điểm URL tương đồng với nhóm phishing.",
                f"Xác suất phishing do mô hình ước lượng: {risk_score}%."
            ]
            recommendation = (
                "Không truy cập hoặc nhập thông tin cá nhân "
                "trên đường link này. Hãy xác minh tên miền "
                "qua kênh chính thức."
            )
        else:
            prediction_label = "benign"
            reasons = [
                "URL được mô hình phân loại là benign.",
                f"Xác suất phishing do mô hình ước lượng: {risk_score}%."
            ]
            recommendation = (
                "Chưa phát hiện dấu hiệu phishing rõ ràng từ mô hình. "
                "Không nên xem đây là bảo đảm an toàn tuyệt đối."
            )

        return {
            "prediction": prediction_label,
            "risk_score": risk_score,
            "level": level,
            "reasons": reasons,
            "recommendation": recommendation
        }

    else:
        raise ValueError(
            "Loai khong hop le. Hay dung 'tin_nhan' hoac 'link'."
        )
