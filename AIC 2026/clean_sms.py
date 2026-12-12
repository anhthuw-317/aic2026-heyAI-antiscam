
import pandas as pd
from pathlib import Path

SMS_DIR = Path("data/sms/vietnamese_sms_dataset-main/vietnamese_sms_dataset-main")

train_path = SMS_DIR / "train.csv"
test_path = SMS_DIR / "test.csv"

train = pd.read_csv(train_path)
test = pd.read_csv(test_path)

# Chuẩn hóa nội dung để kiểm tra trùng lặp
train["_message_clean"] = train["message"].fillna("").str.strip()
test_messages = set(test["message"].fillna("").str.strip())

# Loại khỏi Train những tin nhắn đã xuất hiện trong Test
before = len(train)

train = train[
    ~train["_message_clean"].isin(test_messages)
].copy()

train.drop(columns=["_message_clean"], inplace=True)

print("So dong Train ban dau:", before)
print("So dong Train sau khi loc:", len(train))
print("So dong da loai:", before - len(train))

# Lưu thành file mới, không ghi đè dữ liệu gốc
train.to_csv(SMS_DIR / "train_clean.csv", index=False, encoding="utf-8-sig")

print("\nDa tao file train_clean.csv")
