import re
import sys
from pathlib import Path
from typing import Any, Dict, List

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
URL_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)

VALID_TYPES = ("tin_nhan", "link", "email", "hinh_anh", "ghi_am")
TEXT_LIKE_TYPES = ("tin_nhan", "email", "hinh_anh", "ghi_am")


def _mock_predict(noi_dung: str, loai: str) -> Dict[str, Any]:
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

    urgent_patterns = [
        "otp", "khoa tai khoan", "khóa tài khoản", "tam ngung", "tạm ngừng",
        "xac minh", "xác minh", "cap nhat sinh trac", "cập nhật sinh trắc",
        "truy cap", "truy cập", "http://", "https://", "bit.ly",
        "cong an", "công an", "vien kiem sat", "viện kiểm sát", "chuyen tien", "chuyển tiền"
    ]
    promo_patterns = [
        "trung thuong", "trúng thưởng", "hoan tien", "hoàn tiền",
        "nang han muc", "nâng hạn mức", "vay von", "vay vốn", "giai ngan", "giải ngân"
    ]

    matched_urgent = [p for p in urgent_patterns if p in text_lower]
    if len(matched_urgent) >= 2 or ("otp" in text_lower and ("http" in text_lower or "khoa" in text_lower or "khóa" in text_lower)):
        reasons = [
            "Nội dung tạo tâm lý khẩn cấp, đe dọa hoặc yêu cầu thao tác nhanh để dẫn dụ người dùng.",
            "Có dấu hiệu liên quan đến mã xác thực OTP, chuyển tiền hoặc truy cập liên kết bên ngoài."
        ]
        if URL_PATTERN.search(text_lower) or re.search(r"\.xyz|\.top|bit\.ly", text_lower):
            reasons.append("Nội dung có chứa đường dẫn lạ hoặc liên kết rút gọn đáng ngờ.")
        return {
            "diem_rui_ro": 94,
            "muc_canh_bao": "Nguy hiểm",
            "ly_do": reasons,
            "khuyen_nghi": "Không làm theo yêu cầu khẩn cấp, không bấm vào liên kết lạ và tuyệt đối không đọc/nhập mã OTP hoặc chuyển tiền cho người lạ."
        }

    if any(p in text_lower for p in promo_patterns):
        return {
            "diem_rui_ro": 58,
            "muc_canh_bao": "Nghi ngờ",
            "ly_do": [
                "Chứa từ khóa mời chào ưu đãi tài chính, hoàn tiền, nâng hạn mức hoặc vay vốn dễ gặp trong kịch bản lừa đảo.",
                "Cần xác minh kỹ nguồn gửi qua kênh chính thống."
            ],
            "khuyen_nghi": "Không chuyển khoản phí hồ sơ hay cung cấp thông tin thẻ. Liên hệ hotline chính thức của ngân hàng để xác nhận."
        }

    return {
        "diem_rui_ro": 12,
        "muc_canh_bao": "An toàn",
        "ly_do": [
            "Không phát hiện từ khóa thúc ép khẩn cấp, yêu cầu mã OTP hay dấu hiệu rủi ro rõ rệt trong nội dung."
        ],
        "khuyen_nghi": "Nội dung hiện chưa có dấu hiệu lừa đảo rõ rệt. Luôn duy trì nguyên tắc bảo mật thông tin cá nhân."
    }


def _map_core_result(raw: Dict[str, Any]) -> Dict[str, Any]:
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


def _call_single_engine(clean_text: str, engine_type: str) -> Dict[str, Any]:
    if USE_REAL_MODEL:
        if _core_model_predict is None:
            raise RuntimeError(f"Không thể nạp AIC 2026/model.py: {_MODEL_IMPORT_ERROR}")
        return _map_core_result(_core_model_predict(clean_text, engine_type))
    return _mock_predict(clean_text, engine_type)


def predict(noi_dung: str, loai: str) -> Dict[str, Any]:
    if not noi_dung or not noi_dung.strip():
        raise ValueError("Nội dung kiểm tra không được để trống.")

    if loai not in VALID_TYPES:
        raise ValueError(f"Loại dữ liệu không hợp lệ (chỉ chấp nhận {VALID_TYPES}).")

    clean_text = noi_dung.strip()
    engine_type = "link" if loai == "link" else "tin_nhan"
    raw_result = _call_single_engine(clean_text, engine_type)

    diem = int(max(0, min(100, raw_result.get("diem_rui_ro", 0))))
    ly_do: List[str] = list(raw_result.get("ly_do", [])) if isinstance(raw_result.get("ly_do", []), list) else [str(raw_result.get("ly_do", ""))]

    # Nếu là email hoặc hình ảnh có chứa link, kiểm tra thêm từng URL tìm thấy
    if loai in ("email", "hinh_anh"):
        found_urls = URL_PATTERN.findall(clean_text)[:3]
        for u in found_urls:
            url_res = _call_single_engine(u, "link")
            url_score = int(max(0, min(100, url_res.get("diem_rui_ro", 0))))
            if url_score > diem:
                diem = url_score
            if url_res.get("muc_canh_bao") in ("Nghi ngờ", "Nguy hiểm"):
                ly_do.append(f"Phát hiện liên kết ({url_res.get('muc_canh_bao')}, {url_score}/100) trong nội dung.")

    muc = str(raw_result.get("muc_canh_bao", "Nghi ngờ"))
    if loai in ("email", "hinh_anh") and URL_PATTERN.findall(clean_text):
        muc = "Nguy hiểm" if diem >= 70 else ("Nghi ngờ" if diem >= 40 else "An toàn")
    elif muc not in ("An toàn", "Nghi ngờ", "Nguy hiểm"):
        muc = "Nguy hiểm" if diem >= 70 else ("Nghi ngờ" if diem >= 40 else "An toàn")

    khuyen_nghi = str(
        raw_result.get("khuyen_nghi", "Vui lòng kiểm tra lại thông tin qua kênh chính thức của ngân hàng.")
    )

    return {
        "diem_rui_ro": diem,
        "muc_canh_bao": muc,
        "ly_do": [x for x in ly_do if x],
        "khuyen_nghi": khuyen_nghi,
    }