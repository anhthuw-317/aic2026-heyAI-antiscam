
import pandas as pd
from pathlib import Path

URL_DIR = Path("data/url/PhishVN_v3.1.1_open/data/splits")

df = pd.read_csv(URL_DIR / "url_train.csv", low_memory=False)

print("===== CAC COT TRONG URL =====")
print(df.columns.tolist())

print("\n===== KIEU DU LIEU =====")
print(df.dtypes)

print("\n===== 5 MAU DU LIEU =====")
print(df.head().to_string())

print("\n===== CAC NHAN =====")
print(df["label"].value_counts())
