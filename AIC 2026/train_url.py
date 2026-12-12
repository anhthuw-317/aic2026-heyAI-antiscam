
import pandas as pd
import joblib

from pathlib import Path
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    log_loss
)

# 1. Khai bao duong dan
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data" / "url" / "PhishVN_v3.1.1_open" / "data" / "splits"
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# 2. Doc du lieu
train = pd.read_csv(DATA_DIR / "url_train.csv", low_memory=False)
val = pd.read_csv(DATA_DIR / "url_val.csv", low_memory=False)


# 3. Chon cac cot dau vao
numeric_features = [
    "url_len",
    "num_dots",
    "num_subdomains",
    "has_ip",
    "has_at",
    "suspicious_tld"
]

categorical_features = ["tld"]

# 3.1. Dong bo dac trung suspicious_tld
suspicious_tlds = set(
    train.loc[train["suspicious_tld"] == 1, "tld"]
    .dropna()
    .astype(str)
    .str.lower()
    .unique()
)

train["suspicious_tld"] = (
    train["tld"].astype(str).str.lower()
    .isin(suspicious_tlds).astype(float)
)

val["suspicious_tld"] = (
    val["tld"].astype(str).str.lower()
    .isin(suspicious_tlds).astype(float)
)

print("So TLD dang nghi lay tu tap train:", len(suspicious_tlds))
# Luu danh sach TLD de su dung khi du doan
joblib.dump(
    suspicious_tlds,
    MODEL_DIR / "url_suspicious_tlds.pkl"
)

print("Da luu danh sach TLD dang nghi.")


# 4. Xu ly dac trung
preprocessor = ColumnTransformer(
    transformers=[
        (
            "url_text",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(3, 5),
                max_features=50000
            ),
            "url_norm"
        ),
        (
            "numeric",
            Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler(with_mean=False))
            ]),
            numeric_features
        ),
        (
            "tld",
            Pipeline([
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("onehot", OneHotEncoder(handle_unknown="ignore"))
            ]),
            categorical_features
        )
    ]
)

# 5. Tao mo hinh goc
base_model = Pipeline([
    ("preprocessor", preprocessor),
    ("classifier", LinearSVC(
        C=1.0,
        class_weight="balanced",
        max_iter=10000,
        random_state=42
    ))
])

# 6. Tach du lieu
input_features = (
    ["url_norm"] + numeric_features + categorical_features
)

X_train = train[input_features].copy()
y_train = train["label"]

X_val = val[input_features].copy()
y_val = val["label"]

# 7. Hieu chuan xac suat bang Cross-validation
print("Dang hieu chuan mo hinh URL...")
print("Qua trinh nay co the mat nhieu thoi gian.")

model = CalibratedClassifierCV(
    estimator=base_model,
    method="sigmoid",
    cv=5
)

model.fit(X_train, y_train)

# 8. Du doan tren validation
y_pred = model.predict(X_val)
y_prob = model.predict_proba(X_val)

phishing_index = list(model.classes_).index("phishing")
phishing_probability = y_prob[:, phishing_index]

# 9. Danh gia
print("\n===== KET QUA MO HINH URL SAU HIEU CHUAN =====")

print("Accuracy:", round(accuracy_score(y_val, y_pred), 4))

print(
    "F1-score phishing:",
    round(f1_score(y_val, y_pred, pos_label="phishing"), 4)
)

print(
    "Log Loss:",
    round(log_loss(y_val, y_prob, labels=model.classes_), 4)
)

print("\n===== CLASSIFICATION REPORT =====")
print(classification_report(y_val, y_pred))

print("\n===== CONFUSION MATRIX =====")
print(confusion_matrix(
    y_val,
    y_pred,
    labels=["benign", "phishing"]
))

print("\n===== KIEM TRA XAC SUAT PHISHING =====")

for i in range(min(5, len(X_val))):
    print(
        "URL:", X_val.iloc[i]["url_norm"],
        "| Thuc te:", y_val.iloc[i],
        "| Du doan:", y_pred[i],
        "| Xac suat phishing:",
        round(phishing_probability[i], 4)
    )

# 10. Luu mo hinh da hieu chuan
joblib.dump(model, MODEL_DIR / "url_model.pkl")

print("\nDa luu mo hinh URL da hieu chuan.")
print("Duong dan: models/url_model.pkl")
