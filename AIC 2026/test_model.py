
from model import predict

print("===== KIEM THU MO HINH SMS =====")

sms_samples = [
    "Ma OTP xac thuc giao dich cua ban la 123456",
    "Chuc mung ban trung thuong, bam vao link de nhan qua ngay",
    "Tai khoan cua ban dang duoc dang nhap tren thiet bi la"
]

for sms in sms_samples:
    result = predict(sms, "tin_nhan")
    print("\nTin nhan:", sms)
    print("Ket qua:", result)


print("\n===== KIEM THU MO HINH URL =====")

url_samples = [
    "https://www.google.com",
    "http://nhantienquoctej13.vercel.app",
    "https://www.wikipedia.org"
]

for url in url_samples:
    result = predict(url, "link")
    print("\nDuong link:", url)
    print("Ket qua:", result)
