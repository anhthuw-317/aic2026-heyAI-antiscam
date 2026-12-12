
import pandas as pd
import joblib

from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    log_loss
)

# =====================================
# 1. KHAI BAO DUONG DAN
# =====================================

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = (
    BASE_DIR / "data" / "url"
    / "PhishVN_v3.1.1_open" / "data" / "splits"
)

MODEL_DIR = BASE_DIR / "models"

# =====================================
# 2. TAI MO HINH DA HUAN LUYEN
# =====================================

model = joblib.load(MODEL_DIR / "url_model.pkl")

suspicious_tlds = joblib.load(
    MODEL_DIR / "url_suspicious_tlds.pkl"
)

# =====================================
# 3. DOC TAP TEST
# =====================================

test = pd.read_csv(
    DATA_DIR / "url_test.csv",
    low_memory=False
)

print("So luong mau URL Test:", len(test))

# =====================================
# 4. DONG BO DAC TRUNG
# =====================================

test["suspicious_tld"] = (
    test["tld"].astype(str).str.lower()
    .isin(suspicious_tlds).astype(float)
)

numeric_features = [
    "url_len",
    "num_dots",
    "num_subdomains",
    "has_ip",
    "has_at",
    "suspicious_tld"
]

categorical_features = ["tld"]

input_features = (
    ["url_norm"] + numeric_features + categorical_features
)

X_test = test[input_features].copy()
y_test = test["label"]

# =====================================
# 5. DU DOAN
# =====================================

print("\nDang danh gia mo hinh URL tren tap Test...")

y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)

phishing_index = list(model.classes_).index("phishing")
phishing_probability = y_prob[:, phishing_index]

# =====================================
# 6. TINH CAC CHI SO DANH GIA
# =====================================

print("\n===== KET QUA DANH GIA CUOI CUNG - URL =====")

print("Accuracy:",
      round(accuracy_score(y_test, y_pred), 4))

print("Precision phishing:",
      round(precision_score(
          y_test, y_pred, pos_label="phishing"
      ), 4))

print("Recall phishing:",
      round(recall_score(
          y_test, y_pred, pos_label="phishing"
      ), 4))

print("F1-score phishing:",
      round(f1_score(
          y_test, y_pred, pos_label="phishing"
      ), 4))

print("Log Loss:",
      round(log_loss(
          y_test, y_prob, labels=model.classes_
      ), 4))

# =====================================
# 7. CLASSIFICATION REPORT
# =====================================

print("\n===== CLASSIFICATION REPORT =====")

print(classification_report(
    y_test,
    y_pred,
    labels=["benign", "phishing"],
    zero_division=0
))

# =====================================
# 8. CONFUSION MATRIX
# =====================================

print("===== CONFUSION MATRIX =====")

cm = confusion_matrix(
    y_test,
    y_pred,
    labels=["benign", "phishing"]
)

print(cm)

print("\nThu tu nhan: benign, phishing")

# =====================================
# 9. KIEM TRA MOT SO MAU
# =====================================

print("\n===== KIEM TRA 10 URL DAU TIEN =====")

for i in range(min(10, len(X_test))):
    print(
        "URL:", X_test.iloc[i]["url_norm"],
        "| Thuc te:", y_test.iloc[i],
        "| Du doan:", y_pred[i],
        "| Xac suat phishing:",
        round(phishing_probability[i], 4)
    )

print("\nHoan tat danh gia URL tren tap Test.")
