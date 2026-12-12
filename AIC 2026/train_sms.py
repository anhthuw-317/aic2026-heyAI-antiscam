
import pandas as pd
import joblib

from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    f1_score,
    log_loss
)

# 1. Duong dan
BASE_DIR = Path(__file__).resolve().parent

SMS_DIR = BASE_DIR / "data" / "sms" / "vietnamese_sms_dataset-main" / "vietnamese_sms_dataset-main"
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)

# 2. Doc du lieu
train_df = pd.read_csv(SMS_DIR / "train_clean.csv")
test_df = pd.read_csv(SMS_DIR / "test.csv")

X = train_df["message"].fillna("").astype(str).str.lower()
y = train_df["label"]

X_test = test_df["message"].fillna("").astype(str).str.lower()
y_test = test_df["label"]

# 3. Chia train thanh hai phan
X_train, X_cal, y_train, y_cal = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# 4. TF-IDF
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    max_features=10000
)

X_train_tfidf = vectorizer.fit_transform(X_train)
X_cal_tfidf = vectorizer.transform(X_cal)
X_test_tfidf = vectorizer.transform(X_test)

# 5. Huan luyen LinearSVC
base_model = LinearSVC(
    C=1.0,
    random_state=42,
    max_iter=10000
)

base_model.fit(X_train_tfidf, y_train)

# 6. Hieu chuan xac suat
model = CalibratedClassifierCV(
    estimator=LinearSVC(
        C=1.0,
        random_state=42,
        max_iter=10000
    ),
    method="sigmoid",
    cv=5
)

model.fit(
    vectorizer.transform(X),
    y
)

# 7. Du doan
y_pred = model.predict(X_test_tfidf)
y_prob = model.predict_proba(X_test_tfidf)[:, 1]

# 8. Danh gia
print("\n===== MO HINH SMS SAU HIEU CHUAN =====")

print("Accuracy:", round(accuracy_score(y_test, y_pred), 4))
print("F1-score:", round(
    f1_score(y_test, y_pred, pos_label=1), 4
))

print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=["HAM", "SPAM"],
    zero_division=0
))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

print("\nLog Loss:", round(log_loss(y_test, y_prob), 4))

# 9. Luu mo hinh
joblib.dump(vectorizer, MODEL_DIR / "sms_vectorizer.pkl")
joblib.dump(model, MODEL_DIR / "sms_model.pkl")

print("\nDa luu mo hinh SMS da hieu chuan.")
