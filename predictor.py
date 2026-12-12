import re
import sys
from pathlib import Path
from typing import Any, Dict

# ==============================================================================
# NẠP MÔ HÌNH LÕI TỪ THƯ MỤC AIC 2026/model.py
# ==============================================================================
BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "AIC 2026"

if str(MODEL_DIR) not in sys.path:
    sys.path.insert(0, str(MODEL_DIR))

try:
    from model import predict as _core_model_predict  # noqa: E402
    _MODEL_IMPORT_ERROR = None
except Exception as exc:
    _core_model_predict = None
    _MODEL_IMPORT_ERROR = exc

USE_REAL_MODEL = True


def _mock_predict(noi_dung: str, loai: str) -> Dict[str, Any]:
    """
    Hàm mô phỏng (Mock) sát với kịch bản thực tế để dự phòng hoặc kiểm thử UI.
    """
    text = noi_dung.strip()
    text_lower = text.lower()

    if loai == "link":
        high_risk_keywords = [
            "verify", "xacminh", "xac-minh", "otp", "khoa-tk", "baomat",
            "internetbanking", "login-", ".xyz", ".top", ".click", ".tk"
        ]
        shorteners = ["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd"]
        trusted_domains = [
            "sbv.gov.vn", "vietcombank.com.vn", "bidv.com.vn",
            "vietinbank.vn", "techcombank.com", "mbbank.com.vn", "acb.com.vn"
        ]

        if any(domain in text_lower for domain in trusted_domains) and text_lower.startswith("https://"):
            return {
                "diem_rui_ro": 8,
                "muc_canh_bao": "An toàn",
                "ly_do": [
                    "Tên miền thuộc danh sách cổng thông tin/ngân hàng chính thống tại Việt Nam.",
                    "Đường dẫn sử dụng giao thức bảo mật HTTPS và cấu trúc tên miền rõ ràng."
                ],
                "khuyen_nghi": "Đường link có độ tin cậy cao. Tuy nhiên, bạn vẫn nên kiểm tra kỹ biểu tượng ổ khóa trên trình duyệt trước khi đăng nhập."
            }

        if any(kw in text_lower for kw in high_risk_keywords):
            reasons = [
                "Tên miền chứa từ khóa nhạy cảm thường dùng để giả mạo trang xác minh ngân hàng (ví dụ: verify, otp, baomat).",
                "Tên miền gốc không trùng khớp với hệ thống website chính thức của các tổ chức tín dụng."
            ]
            if text_lower.startswith("http://"):
                reasons.append("Sử dụng giao thức HTTP thiếu mã hóa bảo mật dữ liệu truyền tải.")
            return {
                "diem_rui_ro": 91,
                "muc_canh_bao": "Nguy hiểm",
                "ly_do": reasons,
                "khuyen_nghi": "Tuyệt đối KHÔNG bấm vào đường link này, KHÔNG nhập tên đăng nhập, mật khẩu hoặc mã OTP. Hãy đóng trình duyệt ngay lập tức."
            }

        if any(sh in text_lower for sh in shorteners) or text_lower.startswith("http://") or text_lower.count("-") >= 3:
            return {
                "diem_rui_ro": 56,
                "muc_canh_bao": "Nghi ngờ",
                "ly_do": [
                    "Đường dẫn sử dụng liên kết rút gọn hoặc chứa nhiều ký tự gạch nối làm che giấu tên miền đích thực sự.",
                    "Chưa thể xác thực chủ sở hữu chính thức của trang web từ chuỗi URL."
                ],
                "khuyen_nghi": "Hạn chế truy cập trực tiếp. Nếu thông tin liên quan đến tài khoản ngân hàng, hãy mở ứng dụng Mobile Banking chính thức để kiểm tra."
            }

        return {
            "diem_rui_ro": 15,
            "muc_canh_bao": "An toàn",
            "ly_do": [
                "Cấu trúc đường dẫn bình thường, chưa phát hiện từ khóa giả mạo thương hiệu ngân hàng hoặc đuôi tên miền rủi ro cao."
            ],
            "khuyen_nghi": "Chưa ghi nhận dấu hiệu bất thường rõ rệt, nhưng cần thận trọng nếu trang web yêu cầu cung cấp thông tin cá nhân."
        }

    # Trường hợp loai == "tin_nhan"
    urgent_patterns = [
        "otp", "khoa tai khoan", "khóa tài khoản", "tam ngung", "tạm ngừng",
        "xac minh", "xác minh", "cap nhat sinh trac", "cập nhật sinh trắc",
        "truy cap", "truy cập", "http://", "https://", "bit.ly"
    ]
    promo_patterns = [
        "trung thuong", "trúng thưởng", "hoan tien", "hoàn tiền",
        "nang han muc", "nâng hạn mức", "vay von", "vay vốn", "giai ngan", "giải ngân"
    ]

    matched_urgent = [p for p in urgent_patterns if p in text_lower]
    if len(matched_urgent) >= 2 or ("otp" in text_lower and ("http" in text_lower or "khoa" in text_lower or "khóa" in text_lower)):
        reasons = [
            "Nội dung tạo tâm lý khẩn cấp, đe dọa khóa/tạm ngừng tài khoản để thúc ép người dùng thao tác vội vàng.",
            "Có dấu hiệu dẫn dụ người dùng cung cấp mã xác thực OTP hoặc truy cập liên kết bên ngoài."
        ]
        if re.search(r"https?://|www\.|\.xyz|\.top|bit\.ly", text_lower):
            reasons.append("Tin nhắn đính kèm đường dẫn lạ không thuộc tên miền chính thức của ngân hàng.")
        return {
            "diem_rui_ro": 94,
            "muc_canh_bao": "Nguy hiểm",
            "ly_do": reasons,
            "khuyen_nghi": "Không trả lời tin nhắn, không bấm vào liên kết đính kèm và tuyệt đối không đọc/nhập mã OTP cho bất kỳ ai."
        }

    if any(p in text_lower for p in promo_patterns):
        return {
            "diem_rui_ro": 58,
            "muc_canh_bao": "Nghi ngờ",
            "ly_do": [
                "Chứa từ khóa mời chào ưu đãi tài chính, hoàn tiền hoặc nâng hạn mức thường gặp trong kịch bản lừa đảo.",
                "Không thể xác minh tính chính danh của người gửi nếu không đi kèm SMS Brandname chính thức."
            ],
            "khuyen_nghi": "Không tự ý chuyển khoản phí hồ sơ hay cung cấp thông tin thẻ. Liên hệ số hotline in trên mặt sau thẻ ngân hàng để xác nhận."
        }

    return {
        "diem_rui_ro": 12,
        "muc_canh_bao": "An toàn",
        "ly_do": [
            "Không phát hiện từ khóa thúc ép khẩn cấp, yêu cầu mã OTP hay đường dẫn đáng ngờ trong nội dung tin nhắn."
        ],
        "khuyen_nghi": "Nội dung tin nhắn hiện chưa có dấu hiệu lừa đảo. Luôn duy trì nguyên tắc bảo mật thông tin đăng nhập cá nhân."
    }


def _map_core_result(raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Chuyển đổi kết quả từ AIC 2026/model.py sang định dạng chuẩn của giao diện.
    """
    diem_raw = raw.get("diem_rui_ro", raw.get("risk_score", 0))
    muc_raw = raw.get("muc_canh_bao", raw.get("level", "Nghi ngờ"))
    ly_do_raw = raw.get("ly_do", raw.get("reasons", []))
    khuyen_nghi_raw = raw.get(
        "khuyen_nghi",
        raw.get("recommendation", "Vui lòng kiểm tra lại thông tin qua kênh chính thức của ngân hàng.")
    )

    if isinstance(ly_do_raw, str):
        ly_do_list = [ly_do_raw] if ly_do_raw.strip() else []
    elif isinstance(ly_do_raw, (list, tuple)):
        ly_do_list = [str(item) for item in ly_do_raw if str(item).strip()]
    else:
        ly_do_list = []

    nhan = str(raw.get("prediction", "")).strip()
    if nhan:
        ly_do_list.append(f"Nhãn dự đoán của mô hình: {nhan.upper()}.")

    return {
        "diem_rui_ro": diem_raw,
        "muc_canh_bao": muc_raw,
        "ly_do": ly_do_list,
        "khuyen_nghi": khuyen_nghi_raw,
    }


def predict(noi_dung: str, loai: str) -> Dict[str, Any]:
    """
    Hàm chuẩn hóa đầu vào/đầu ra gọi từ giao diện Streamlit.
    """
    if not noi_dung or not noi_dung.strip():
        raise ValueError("Nội dung kiểm tra không được để trống.")

    if loai not in ("tin_nhan", "link"):
        raise ValueError("Loại dữ liệu không hợp lệ (chỉ chấp nhận 'tin_nhan' hoặc 'link').")

    clean_text = noi_dung.strip()

    if USE_REAL_MODEL:
        if _core_model_predict is None:
            raise RuntimeError(f"Không thể nạp AIC 2026/model.py: {_MODEL_IMPORT_ERROR}")
        raw_result = _map_core_result(_core_model_predict(clean_text, loai))
    else:
        raw_result = _mock_predict(clean_text, loai)

    # Chuẩn hóa và ép kiểu dữ liệu đầu ra để đảm bảo UI luôn hiển thị ổn định
    diem = int(max(0, min(100, raw_result.get("diem_rui_ro", 0))))
    muc = str(raw_result.get("muc_canh_bao", "Nghi ngờ"))
    if muc not in ("An toàn", "Nghi ngờ", "Nguy hiểm"):
        muc = "Nguy hiểm" if diem >= 70 else ("Nghi ngờ" if diem >= 40 else "An toàn")

    ly_do = raw_result.get("ly_do", [])
    if isinstance(ly_do, str):
        ly_do = [ly_do]

    khuyen_nghi = str(
        raw_result.get("khuyen_nghi", "Vui lòng kiểm tra lại thông tin qua kênh chính thức của ngân hàng.")
    )

    return {
        "diem_rui_ro": diem,
        "muc_canh_bao": muc,
        "ly_do": ly_do,
        "khuyen_nghi": khuyen_nghi
    }