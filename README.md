# 🛡️ SafeGuard AI — Phòng chống lừa đảo ngân hàng

Ứng dụng web bằng **Python và Streamlit** hỗ trợ kiểm tra nội dung SMS/Zalo, Email, URL, hình ảnh OCR và bản ghi âm cuộc gọi. Ứng dụng chấm điểm rủi ro **0–100**, phân loại **An toàn / Nghi ngờ / Nguy hiểm**, giải thích dấu hiệu phát hiện và đề xuất hành động an toàn.

**Đề tài:** AIC 2026 — HEY AI
**Ứng dụng demo:** `http://localhost:8501`

---

## Tính năng chính

- Kiểm tra 5 loại dữ liệu: tin nhắn, đường link, Email, hình ảnh OCR và ghi âm.
- Ghi âm trực tiếp bằng Web Speech API trong trình duyệt hoặc tải file ghi âm để chuyển thành văn bản.
- Trích xuất chữ từ ảnh bằng Tesseract OCR.
- Tích hợp mô hình học máy thực tế cho SMS và URL:
  - `sms_model.pkl` + `sms_vectorizer.pkl`
  - `url_model.pkl` + `url_suspicious_tlds.pkl`
- Đồng hồ điểm rủi ro, mức cảnh báo màu sắc, lý do phát hiện và khuyến nghị xử lý.
- Chọn kịch bản mẫu An toàn, Nghi ngờ hoặc Nguy hiểm.
- Bảng tin chiêu trò lừa đảo, liên kết tin tức báo chí và robot đưa ra lời khuyên.
- Đăng ký/đăng nhập demo, lưu lịch sử kiểm tra và nhật ký cảnh báo.
- Lưu dữ liệu bằng SQLite khi thư viện và cơ sở dữ liệu khả dụng.
- Giao diện tiếng Việt, responsive và hỗ trợ chế độ giảm chuyển động.

---

## Cấu trúc thư mục

```text
aic2026-nhom3-anti-scam/
├── .streamlit/
│   └── config.toml
├── AIC 2026/
│   ├── data/
│   ├── models/
│   │   ├── sms_model.pkl
│   │   ├── sms_vectorizer.pkl
│   │   ├── url_model.pkl
│   │   └── url_suspicious_tlds.pkl
│   ├── notebooks/
│   ├── model.py
│   ├── train_sms.py
│   ├── train_url.py
│   ├── evaluate_sms.py
│   ├── evaluate_url.py
│   ├── test_model.py
│   └── requirements.txt
├── app.py
├── predictor.py
├── sample_data.py
├── database.py
├── safeguard.db
├── requirements.txt
├── packages.txt
├── .gitignore
└── README.md
```

---

## Yêu cầu môi trường

- Python 3.9 trở lên.
- `pip`.
- Tesseract OCR để đọc chữ từ ảnh.
- FFmpeg để xử lý các định dạng ghi âm không phải `.wav`.
- Trình duyệt Chrome hoặc Edge để dùng ghi âm trực tiếp bằng Web Speech API.

---

## Cài đặt và chạy

### Windows

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Hoặc chạy bằng Python:

```powershell
python -m streamlit run app.py
```

Sau khi khởi động, mở `http://localhost:8501`.

### Cài công cụ hệ thống

Trên Ubuntu/Debian hoặc môi trường triển khai Streamlit Cloud có thể cài qua `packages.txt`:

```text
tesseract-ocr
tesseract-ocr-vie
ffmpeg
```

Trên Windows cần cài Tesseract và FFmpeg, sau đó đảm bảo các lệnh `tesseract` và `ffmpeg` có trong `PATH`.

---

## Quy trình hoạt động

1. Người dùng chọn tin nhắn, URL, Email, ảnh hoặc ghi âm; có thể dùng kịch bản mẫu.
2. Với ảnh, ứng dụng dùng OCR để trích xuất chữ. Với ghi âm, ứng dụng dùng SpeechRecognition hoặc mic trình duyệt.
3. `app.py` chuẩn hóa dữ liệu đầu vào và gọi `predict()` trong `predictor.py`.
4. `predictor.py` gửi dữ liệu sang mô hình lõi trong `AIC 2026/model.py`:
   - Văn bản dùng TF-IDF và `sms_model.pkl`.
   - URL trích xuất đặc trưng tên miền/TLD và dùng `url_model.pkl`.
5. Điểm rủi ro được chuyển thành mức An toàn, Nghi ngờ hoặc Nguy hiểm.
6. Kết quả, lý do, khuyến nghị, lịch sử kiểm tra và cảnh báo được hiển thị trên giao diện.

---

## Điểm rủi ro và ngưỡng cảnh báo

- **An toàn:** `0–39`
- **Nghi ngờ:** `40–69`
- **Nguy hiểm:** `70–100`
- Điểm mô hình dựa trên xác suất phân loại; chưa phải xác suất hiệu chuẩn.
- Kết quả là cảnh báo hỗ trợ, không thay thế xác nhận từ ngân hàng hoặc cơ quan chức năng.

---

## Lưu ý bảo mật và dữ liệu

- Không nhập OTP, mật khẩu, số CCCD, số thẻ hoặc số tài khoản thật.
- Kịch bản trong `sample_data.py` là dữ liệu giả lập.
- Nội dung nhạy cảm trong nhật ký được che trước khi lưu.
- Cảnh báo người thân là tính năng mô phỏng và chưa gửi SMS thật.
- Model và dữ liệu cảnh báo hiện là phiên bản cục bộ; chưa có feed cảnh báo thời gian thực.
- Đừng truy cập trực tiếp link đáng ngờ. Hãy xác minh qua ứng dụng, website hoặc hotline chính thức.

---

## Thông tin thực hiện

- **Đề tài:** AI hỗ trợ nhận diện tin nhắn và đường link lừa đảo cho người dùng ngân hàng.
- **Nhóm:** HEY AI.
- **Cuộc thi:** AIC 2026.