
import joblib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Tai mo hinh da hieu chuan
vectorizer = joblib.load(BASE_DIR / "models" / "sms_vectorizer.pkl")
model = joblib.load(BASE_DIR / "models" / "sms_model.pkl")

messages = [
    "Ma OTP cua ban la 123456",
    "Chuc mung ban trung thuong, bam vao link de nhan qua ngay",
    "Tai khoan cua ban dang duoc dang nhap tren thiet bi la",
]

print("===== KIEM TRA XAC SUAT SMS =====")

for message in messages:
    X = vectorizer.transform([message.lower()])

    prediction = model.predict(X)[0]
    probabilities = model.predict_proba(X)[0]

    spam_index = list(model.classes_).index(1)
    spam_probability = probabilities[spam_index]

    risk_score = round(spam_probability * 100)

    print("\nTin nhan:", message)
    print("Nhan:", "SPAM" if prediction == 1 else "HAM")
    print("Xac suat SPAM:", round(spam_probability, 4))
    print("Diem rui ro:", risk_score, "/100")
