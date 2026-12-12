
import pandas as pd
import joblib

from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
    log_loss
)

# =====================================
# 1. KHAI BAO DUONG DAN
# =====================================

BASE_DIR = Path(__file__).resolve().parent

SMS_DIR = (
    BASE_DIR / "data" / "sms"
    / "vietnamese_sms_dataset-main"
    / "vietnamese_sms_dataset-main"
)

MODEL_DIR = BASE_DIR / "models"

# =====================================
# 2. TAI MO HINH SMS DA HUAN LUYEN
# =====================================

vectorizer = joblib.load(
    MODEL_DIR / "sms_vectorizer.pkl"
)

model = joblib.load(
    MODEL_DIR / "sms_model.pkl"
)

# =====================================
# 3. DOC TAP TEST
# =====================================

test_df = pd.read_csv(SMS_DIR / "test.csv")

X_test = (
    test_df["message"]
    .fillna("")
    .astype(str)
    .str.lower()
)

y_test = test_df["label"]

print("So luong mau SMS Test:", len(test_df))

# =====================================
# 4. CHUYEN DOI TF-IDF
# =====================================

X_test_tfidf = vectorizer.transform(X_test)

# =====================================
# 5. DU DOAN
# =====================================

print("\nDang danh gia mo hinh SMS tren tap Test...")

y_pred = model.predict(X_test_tfidf)

y_prob = model.predict_proba(X_test_tfidf)

# Tim vi tri cua nhan SPAM
spam_index = list(model.classes_).index(1)

spam_probability = y_prob[:, spam_index]

# =====================================
# 6. TINH CAC CHI SO DANH GIA
# =====================================

print("\n===== KET QUA DANH GIA CUOI CUNG - SMS =====")

print("Accuracy:",
      round(accuracy_score(y_test, y_pred), 4))

print("Precision SPAM:",
      round(precision_score(
          y_test, y_pred, pos_label=1, zero_division=0
      ), 4))

print("Recall SPAM:",
      round(recall_score(
          y_test, y_pred, pos_label=1, zero_division=0
      ), 4))

print("F1-score SPAM:",
      round(f1_score(
          y_test, y_pred, pos_label=1, zero_division=0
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
    labels=[0, 1],
    target_names=["HAM", "SPAM"],
    zero_division=0
))

# =====================================
# 8. CONFUSION MATRIX
# =====================================

print("===== CONFUSION MATRIX =====")

cm = confusion_matrix(
    y_test,
    y_pred,
    labels=[0, 1]
)

print(cm)

print("\nThu tu nhan: HAM, SPAM")

# =====================================
# 9. KIEM TRA 10 TIN NHAN DAU TIEN
# =====================================

print("\n===== KIEM TRA 10 TIN NHAN DAU TIEN =====")

for i in range(min(10, len(X_test))):

    print(
        "\nTin nhan:", X_test.iloc[i],
        "| Thuc te:", "SPAM" if y_test.iloc[i] == 1 else "HAM",
        "| Du doan:", "SPAM" if y_pred[i] == 1 else "HAM",
        "| Xac suat SPAM:",
        round(spam_probability[i], 4)
    )

print("\nHoan tat danh gia SMS tren tap Test.")

