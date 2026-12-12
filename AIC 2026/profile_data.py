
import pandas as pd
from pathlib import Path

# Đường dẫn dữ liệu
SMS_DIR = Path("data/sms/vietnamese_sms_dataset-main/vietnamese_sms_dataset-main")

URL_DIR = Path("data/url/PhishVN_v3.1.1_open/data/splits")


def check_dataset(name, path, label_col, content_col):

    print("\n" + "=" * 60)
    print("DATASET:", name)
    print("=" * 60)

    df = pd.read_csv(path)

    print("So dong, cot:", df.shape)

    print("\nSo du lieu thieu:")
    print(df.isnull().sum())

    print("\nSo dong trung lap:", df.duplicated().sum())

    print("\nPhan bo nhan:")
    print(df[label_col].value_counts(dropna=False))

    print("\nTy le nhan (%):")
    print(
        df[label_col]
        .value_counts(normalize=True, dropna=False)
        .mul(100)
        .round(2)
    )

    print("\nSo noi dung rong:",
          df[content_col].isna().sum())

    print("\n5 mau du lieu:")
    print(df[[content_col, label_col]].head().to_string(index=False))


# KIEM TRA SMS
check_dataset(
    "SMS TRAIN",
    SMS_DIR / "train.csv",
    "label",
    "message"
)

check_dataset(
    "SMS TEST",
    SMS_DIR / "test.csv",
    "label",
    "message"
)


# KIEM TRA URL
for split in ["url_train.csv", "url_val.csv", "url_test.csv"]:

    check_dataset(
        split.upper(),
        URL_DIR / split,
        "label",
        "url"
    )
