
import pandas as pd
from pathlib import Path

SMS_DIR = Path("data/sms/vietnamese_sms_dataset-main/vietnamese_sms_dataset-main")
URL_DIR = Path("data/url/PhishVN_v3.1.1_open/data/splits")

# 1. Kiểm tra trùng lặp SMS giữa Train và Test
sms_train = pd.read_csv(SMS_DIR / "train.csv")
sms_test = pd.read_csv(SMS_DIR / "test.csv")

print("===== KIEM TRA SMS =====")
print("Nhan SMS:")
print(sms_train["label"].value_counts())

print("\nTin nhan trung giua Train va Test:")
train_messages = set(sms_train["message"].dropna())
test_messages = set(sms_test["message"].dropna())

print(len(train_messages & test_messages))

# 2. Kiểm tra trùng lặp URL giữa các tập
url_train = pd.read_csv(URL_DIR / "url_train.csv", low_memory=False)
url_val = pd.read_csv(URL_DIR / "url_val.csv", low_memory=False)
url_test = pd.read_csv(URL_DIR / "url_test.csv", low_memory=False)

print("\n===== KIEM TRA URL =====")

train_urls = set(url_train["url_norm"].dropna())
val_urls = set(url_val["url_norm"].dropna())
test_urls = set(url_test["url_norm"].dropna())

print("Train va Validation:", len(train_urls & val_urls))
print("Train va Test:", len(train_urls & test_urls))
print("Validation va Test:", len(val_urls & test_urls))
