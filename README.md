Dưới đây là nội dung file **`README.md`** hoàn chỉnh, phản ánh chính xác cấu trúc thư mục thực tế, cách vận hành mô hình lõi trong `AIC 2026/`, cách cài đặt và lưu ý an toàn dữ liệu của dự án:

```markdown
# 🛡️ Trợ lý AI Nhận diện Tin nhắn & Đường link Lừa đảo (AIC 2026 – Nhóm 3)

Ứng dụng web MVP được xây dựng bằng **Python** và **Streamlit**, hỗ trợ người dùng cá nhân kiểm tra nhanh nội dung tin nhắn (SMS/Zalo/Email) và đường dẫn (URL) nghi ngờ giả mạo trong lĩnh vực tài chính – ngân hàng tại Việt Nam. Hệ thống trả về điểm rủi ro (`0–100`), mức độ cảnh báo (`An toàn` / `Nghi ngờ` / `Nguy hiểm`), lý do phát hiện và khuyến nghị hành động an toàn.

---

## 🎯 Tính năng chính

- **Phân tích đa kênh (`tin_nhan` & `link`):** Hỗ trợ đánh giá đồng thời nội dung tin nhắn văn bản và chuỗi đường dẫn URL.
- **Tích hợp mô hình Machine Learning thực tế:** Kết nối trực tiếp với hai mô hình đã huấn luyện (`sms_model.pkl`, `url_model.pkl`) cùng bộ trích xuất đặc trưng trong thư mục `AIC 2026/`.
- **Chấm điểm & phân tầng rủi ro trực quan:** Hiển thị thanh đo điểm rủi ro (`0–100`), nhãn cảnh báo theo màu sắc, danh sách lý do giải thích và khuyến nghị phòng tránh.
- **Bộ tình huống mẫu tích hợp sẵn:** Cho phép chọn nhanh các kịch bản giả lập (an toàn, nghi ngờ, nguy hiểm) để kiểm thử và trình diễn.
- **Lịch sử kiểm tra theo phiên:** Lưu lại các lượt tra cứu trong phiên làm việc hiện tại để tiện đối chiếu.

---

## 📂 Cấu trúc thư mục dự án

```text
aic2026-nhom3-anti-scam/
├── .streamlit/
│   └── config.toml            # Cấu hình giao diện và chủ đề Streamlit
├── AIC 2026/                  # Thư mục lõi xử lý dữ liệu và mô hình AI
│   ├── models/                # Các tệp mô hình & vectorizer đã huấn luyện (.pkl)
│   │   ├── sms_model.pkl
│   │   ├── sms_vectorizer.pkl
│   │   ├── url_model.pkl
│   │   └── url_suspicious_tlds.pkl
│   ├── notebooks/             # Các notebook thử nghiệm và phân tích dữ liệu
│   ├── model.py               # Hàm dự đoán lõi predict(noi_dung, loai) & trích xuất đặc trưng URL
│   ├── train_sms.py           # Mã nguồn huấn luyện mô hình phân loại tin nhắn
│   ├── train_url.py           # Mã nguồn huấn luyện mô hình phân loại URL
│   ├── evaluate_sms.py        # Đánh giá hiệu năng mô hình SMS
│   ├── evaluate_url.py        # Đánh giá hiệu năng mô hình URL
│   ├── test_model.py          # Kiểm thử nhanh mô hình lõi
│   └── requirements.txt       # Danh sách thư viện của phần mô hình
├── app.py                     # Giao diện người dùng chính (Streamlit)
├── predictor.py               # Lớp cầu nối chuẩn hóa dữ liệu giữa UI và mô hình lõi
├── sample_data.py             # Bộ dữ liệu tình huống mẫu giả lập phục vụ demo
├── requirements.txt           # Danh sách thư viện cài đặt cho toàn bộ ứng dụng
├── .gitignore                 # Cấu hình loại trừ tệp tạm và môi trường cục bộ
└── README.md                  # Tài liệu hướng dẫn dự án

```

---

## ⚙️ Hướng dẫn cài đặt và chạy ứng dụng

### 1. Yêu cầu môi trường

* Python **3.9** trở lên.
* Trình quản lý gói `pip`.

### 2. Cài đặt thư viện

Mở Terminal tại thư mục gốc `aic2026-nhom3-anti-scam/` và chạy:

```bash
pip install -r requirements.txt

```

### 3. Khởi chạy ứng dụng web

```bash
streamlit run app.py

```

*(Hoặc `python -m streamlit run app.py` trên Windows.)*

Sau khi chạy lệnh, trình duyệt sẽ tự động mở giao diện tại địa chỉ `http://localhost:8501`.

---

## 🔍 Quy trình hoạt động

1. Người dùng chọn loại nội dung cần kiểm tra (**Tin nhắn** hoặc **Đường link**) trên `app.py` hoặc chọn nhanh một tình huống từ `sample_data.py`.
2. Giao diện gửi dữ liệu sang hàm `predict(noi_dung, loai)` trong `predictor.py`.
3. `predictor.py` gọi trực tiếp mô hình lõi trong `AIC 2026/model.py` để tiền xử lý, trích xuất đặc trưng (TF-IDF cho SMS; đặc trưng cấu trúc tên miền & TLD cho URL) và tính xác suất rủi ro.
4. Kết quả được chuẩn hóa về 4 trường (`diem_rui_ro`, `muc_canh_bao`, `ly_do`, `khuyen_nghi`) và hiển thị trực quan trên giao diện.

---

## 🔒 Lưu ý về bảo mật và tuân thủ dữ liệu

* Toàn bộ kịch bản trong `sample_data.py` là **dữ liệu giả lập (synthetic data)** được biên soạn phục vụ mục đích kiểm thử và minh họa.
* Người dùng **không nhập** mã OTP, mật khẩu, số CCCD, số thẻ ngân hàng hoặc thông tin định danh cá nhân (PII) thật vào hệ thống.
* Kết quả phân tích mang tính chất cảnh báo tham khảo, hỗ trợ người dùng nâng cao cảnh giác trước các thủ đoạn lừa đảo trực tuyến.

---

## 👥 Thông tin thực hiện

* **Đề tài:** Ứng dụng AI hỗ trợ nhận diện tin nhắn và đường link lừa đảo cho người dùng ngân hàng.
* **Nhóm thực hiện:** Nhóm 3 – Cuộc thi **AIC 2026**.