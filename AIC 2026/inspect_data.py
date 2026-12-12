
import pandas as pd
from pathlib import Path

# Đường dẫn thư mục dữ liệu
BASE_DIR = Path("data")

# Tìm tất cả file CSV trong sms và url
for folder in ["sms", "url"]:

    print("\n" + "=" * 60)
    print(f"KIỂM TRA DỮ LIỆU: {folder.upper()}")
    print("=" * 60)

    folder_path = BASE_DIR / folder

    csv_files = list(folder_path.rglob("*.csv"))

    if not csv_files:
        print("Không tìm thấy file CSV!")
        continue

    for file in csv_files:

        print("\n" + "-" * 50)
        print("Tên file:", file.name)
        print("Đường dẫn:", file)
        print("Kích thước:", round(file.stat().st_size / 1024, 2), "KB")

        try:
            df = pd.read_csv(
                file,
                nrows=5,
                sep=None,
                engine="python",
                encoding="utf-8-sig"
            )

            print("\nCác cột:")
            print(df.columns.tolist())

            print("\n5 dòng dữ liệu đầu:")
            print(df.to_string(index=False))

        except Exception as e:
            print("Lỗi đọc file:", e)
