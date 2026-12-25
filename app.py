"""
SafeGuard AI – Trợ lý AI nhận diện tin nhắn & đường link lừa đảo ngân hàng
AIC 2026 – HEY AI

Chạy:  streamlit run app.py
Cần cùng thư mục:  predictor.py (predict, USE_REAL_MODEL), sample_data.py (SAMPLE_CASES), database.py
Khuyến nghị: đặt file config.toml vào .streamlit/config.toml để ép theme sáng.
"""
from __future__ import annotations

from datetime import datetime
import html
import hashlib
import hmac
import io
import base64
import inspect
import json
import logging
import os
import re
import secrets
import tempfile
import time

import streamlit as st
import streamlit.components.v1 as components
from predictor import USE_REAL_MODEL, predict
from sample_data import SAMPLE_CASES

try:
    import database as db
    DB_AVAILABLE = True
except Exception:  # noqa: BLE001
    db = None
    DB_AVAILABLE = False

# ───────────────────────── 1. CẤU HÌNH CHUNG ─────────────────────────
# ───────────────────────── ICON (lucide.dev, giấy phép ISC) ─────────────────────────
LUCIDE = {
    "chevron-down": '<path d="m6 9 6 6 6-6" />',
    "shield-alert": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><path d="M12 8v4" /><path d="M12 16h.01" />',
    "phone-call": '<path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z" /><path d="M14.05 2a9 9 0 0 1 8 7.94" /><path d="M14.05 6A5 5 0 0 1 18 10" />',
    "message-square-warning": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" /><path d="M12 7v2" /><path d="M12 13h.01" />',
    "external-link": '<path d="M15 3h6v6" /><path d="M10 14 21 3" /><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />',
    "pencil-line": '<path d="M12 20h9" /><path d="M16.376 3.622a1 1 0 0 1 3.002 3.002L7.368 18.635a2 2 0 0 1-.855.506l-2.872.838a.5.5 0 0 1-.62-.62l.838-2.872a2 2 0 0 1 .506-.854z" /><path d="m15 5 3 3" />',
    "arrow-left": '<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>',
    "shield-check": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" /><path d="m9 12 2 2 4-4" />',
    "menu": '<line x1="4" x2="20" y1="12" y2="12" /><line x1="4" x2="20" y1="6" y2="6" /><line x1="4" x2="20" y1="18" y2="18" />',
    "sparkles": '<path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z" /><path d="M20 3v4" /><path d="M22 5h-4" /><path d="M4 17v2" /><path d="M5 18H3" />',
    "info": '<circle cx="12" cy="12" r="10" /><path d="M12 16v-4" /><path d="M12 8h.01" />',
    "gauge": '<path d="m12 14 4-4" /><path d="M3.34 19a10 10 0 1 1 17.32 0" />',
    "mic": '<path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z" /><path d="M19 10v2a7 7 0 0 1-14 0v-2" /><line x1="12" x2="12" y1="19" y2="22" />',
    "compass": '<path d="m16.24 7.76-1.804 5.411a2 2 0 0 1-1.265 1.265L7.76 16.24l1.804-5.411a2 2 0 0 1 1.265-1.265z" /><circle cx="12" cy="12" r="10" />',
    "lock-keyhole": '<circle cx="12" cy="16" r="1" /><rect x="3" y="10" width="18" height="12" rx="2" /><path d="M7 10V7a5 5 0 0 1 10 0v3" />',
    "link": '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" /><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />',
    "landmark": '<line x1="3" x2="21" y1="22" y2="22" /><line x1="6" x2="6" y1="18" y2="11" /><line x1="10" x2="10" y1="18" y2="11" /><line x1="14" x2="14" y1="18" y2="11" /><line x1="18" x2="18" y1="18" y2="11" /><polygon points="12 2 20 7 4 7" />',
    "search": '<circle cx="11" cy="11" r="8" /><path d="m21 21-4.3-4.3" />',
    "siren": '<path d="M7 18v-6a5 5 0 1 1 10 0v6" /><path d="M5 21a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-1a2 2 0 0 0-2-2H7a2 2 0 0 0-2 2z" /><path d="M21 12h1" /><path d="M18.5 4.5 18 5" /><path d="M2 12h1" /><path d="M12 2v1" /><path d="m4.929 4.929.707.707" /><path d="M12 12v6" />',
    "triangle-alert": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3" /><path d="M12 9v4" /><path d="M12 17h.01" />',
    "circle-check": '<circle cx="12" cy="12" r="10" /><path d="m9 12 2 2 4-4" />',
    "message-circle": '<path d="M7.9 20A9 9 0 1 0 4 16.1L2 22Z" />',
    "lightbulb": '<path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5" /><path d="M9 18h6" /><path d="M10 22h4" />',
    "clock": '<circle cx="12" cy="12" r="10" /><polyline points="12 6 12 12 16 14" />',
    "timer": '<line x1="10" x2="14" y1="2" y2="2" /><line x1="12" x2="15" y1="14" y2="11" /><circle cx="12" cy="14" r="8" />',
    "key-round": '<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z" /><circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />',
    "user-plus": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" /><line x1="19" x2="19" y1="8" y2="14" /><line x1="22" x2="16" y1="11" y2="11" />',
    "save": '<path d="M15.2 3a2 2 0 0 1 1.4.6l3.8 3.8a2 2 0 0 1 .6 1.4V19a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z" /><path d="M17 21v-7a1 1 0 0 0-1-1H8a1 1 0 0 0-1 1v7" /><path d="M7 3v4a1 1 0 0 0 1 1h7" />',
    "log-out": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" /><polyline points="16 17 21 12 16 7" /><line x1="21" x2="9" y1="12" y2="12" />',
    "user": '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2" /><circle cx="12" cy="7" r="4" />',
    "phone": '<path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z" />',
    "settings": '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" /><circle cx="12" cy="12" r="3" />',
    "scan-text": '<path d="M3 7V5a2 2 0 0 1 2-2h2" /><path d="M17 3h2a2 2 0 0 1 2 2v2" /><path d="M21 17v2a2 2 0 0 1-2 2h-2" /><path d="M7 21H5a2 2 0 0 1-2-2v-2" /><path d="M7 8h8" /><path d="M7 12h10" /><path d="M7 16h6" />',
    "audio-lines": '<path d="M2 10v3" /><path d="M6 6v11" /><path d="M10 3v18" /><path d="M14 8v7" /><path d="M18 5v13" /><path d="M22 10v3" />',
    "trash-2": '<path d="M3 6h18" /><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6" /><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2" /><line x1="10" x2="10" y1="11" y2="17" /><line x1="14" x2="14" y1="11" y2="17" />',
    "eraser": '<path d="m7 21-4.3-4.3c-1-1-1-2.5 0-3.4l9.6-9.6c1-1 2.5-1 3.4 0l5.6 5.6c1 1 1 2.5 0 3.4L13 21" /><path d="M22 21H7" /><path d="m5 11 9 9" />',
    "library": '<path d="m16 6 4 14" /><path d="M12 6v14" /><path d="M8 8v12" /><path d="M4 4v16" />',
    "circle-help": '<circle cx="12" cy="12" r="10" /><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" /><path d="M12 17h.01" />',
    "lock": '<rect width="18" height="11" x="3" y="11" rx="2" ry="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" />',
    "square": '<rect width="18" height="18" x="3" y="3" rx="2" />',
    "copy": '<rect width="14" height="14" x="8" y="8" rx="2" ry="2" /><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" />',
    "mail": '<rect width="20" height="16" x="2" y="4" rx="2" /><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />',
    "image": '<rect width="18" height="18" x="3" y="3" rx="2" ry="2" /><circle cx="9" cy="9" r="2" /><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21" />',
}
ICON_COLOR = "#1D4ED8"


def icon_uri(name: str, color: str = ICON_COLOR) -> str:
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" '
        f'stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{LUCIDE[name]}</svg>'
    )
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


def mdi(name: str, color: str = ICON_COLOR) -> str:
    """Icon dùng trong nhãn nút, tab, radio... (Markdown)."""
    return f"![{name}]({icon_uri(name, color)})"


def _icon_tokens(text: str, render) -> str:
    return re.sub(
        r"\[\[([a-z0-9-]+)(?::(#[0-9A-Fa-f]{6}))?\]\]",
        lambda m: render(m[1], m[2] or ICON_COLOR) if m[1] in LUCIDE else m[0],
        text,
    )


def icons_in(markup: str) -> str:
    """Thay [[tên-icon]] hoặc [[tên-icon:#màu]] trong HTML bằng icon."""
    return _icon_tokens(markup, lambda n, c: (
        f'<img class="lc" alt="" src="{icon_uri(n, c)}" style="width:1.15em;height:1.15em;vertical-align:-.2em">'
    ))


def md_icons(text: str) -> str:
    return _icon_tokens(text, mdi)


_PAGE_ICON = icon_uri("shield-check")


st.set_page_config(
    page_title="SafeGuard AI | Phòng chống lừa đảo ngân hàng – AIC 2026",
    page_icon=_PAGE_ICON,
    layout="wide",
    initial_sidebar_state="auto",
)

TEAM = "HEY AI – AIC 2026"
CONTACT = "heyai@gmail.com"
MAX_CHARS = 2000

TYPE_MESSAGE = "💬 Tin nhắn (SMS / Zalo)"
TYPE_LINK = "🔗 Đường link (URL)"
TYPE_EMAIL = "✉️ Email"
TYPE_IMAGE = "🖼️ Hình ảnh (OCR)"
TYPE_AUDIO = "🎙️ Bản ghi âm cuộc gọi"

TYPE_ICONS = {
    TYPE_MESSAGE: "message-circle", TYPE_LINK: "link", TYPE_EMAIL: "mail",
    TYPE_IMAGE: "image", TYPE_AUDIO: "mic",
}
ALL_INPUT_TYPES = [TYPE_MESSAGE, TYPE_LINK, TYPE_EMAIL, TYPE_IMAGE, TYPE_AUDIO]

TYPE_TO_CODE = {
    TYPE_MESSAGE: "tin_nhan",
    TYPE_LINK: "link",
    TYPE_EMAIL: "email",
    TYPE_IMAGE: "hinh_anh",
    TYPE_AUDIO: "ghi_am",
}
CODE_TO_TYPE = {v: k for k, v in TYPE_TO_CODE.items()}

TYPE_LABELS_VI = {
    "tin_nhan": "Tin nhắn",
    "link": "Đường link",
    "email": "Email",
    "hinh_anh": "Hình ảnh (OCR)",
    "ghi_am": "Bản ghi âm cuộc gọi",
}

LEVELS = {
    "Nguy hiểm": dict(cls="danger", icon="siren", color="#DC2626", headline="NGUY HIỂM",
                      sub="Phát hiện nhiều tín hiệu giả mạo hoặc lừa đảo rủi ro cao. Cần cảnh giác tối đa."),
    "Nghi ngờ": dict(cls="warning", icon="triangle-alert", color="#D97706", headline="NGHI NGỜ",
                     sub="Nội dung có yếu tố kém minh bạch hoặc bất thường. Nên xác minh qua kênh chính thức."),
    "An toàn": dict(cls="safe", icon="circle-check", color="#059669", headline="AN TOÀN",
                    sub="Chưa ghi nhận dấu hiệu lừa đảo rõ rệt từ nội dung được kiểm tra."),
}

SCAM_NEWS_DATA = [
    {
        "type": "danger",
        "title": "Giả mạo SMS ngân hàng báo khóa thẻ",
        "summary": "Tin nhắn báo tài khoản gặp sự cố và đính kèm đường dẫn giả mạo để đánh cắp mật khẩu, mã OTP.",
        "advice": "Không bấm link trong SMS. Gọi tổng đài chính thức in trên mặt sau thẻ.",
    },
    {
        "type": "danger",
        "title": "Lừa đảo chiếm đoạt mã xác thực OTP",
        "summary": "Đối tượng giả danh nhân viên ngân hàng hoặc công an yêu cầu đọc mã OTP để hủy giao dịch hoặc hoàn tiền.",
        "advice": "Tuyệt đối không cung cấp mã OTP cho bất kỳ ai.",
    },
    {
        "type": "warning",
        "title": "Link rút gọn giả mạo trang đăng nhập",
        "summary": "Website giả có giao diện giống ngân hàng thật nhưng dùng tên miền lạ hoặc link rút gọn.",
        "advice": "Kiểm tra kỹ địa chỉ URL trước khi nhập thông tin đăng nhập.",
    },
    {
        "type": "warning",
        "title": "Thúc ép xử lý gấp trong 15 phút",
        "summary": "Tạo tâm lý hoang mang bằng lời đe dọa khóa tài khoản hoặc phạt tiền nếu không làm theo ngay.",
        "advice": "Chậm một nhịp, giữ bình tĩnh và xác minh qua kênh chính thống.",
    },
]

PRESS_NEWS_DATA = [
    {
        "source": "VnExpress",
        "title": "Chuyên mục Lừa đảo trực tuyến",
        "url": "https://vnexpress.net/tag/lua-dao-truc-tuyen-20962",
    },
    {
        "source": "Tuổi Trẻ",
        "title": "Tin tức Lừa đảo trực tuyến",
        "url": "https://tuoitre.vn/lua-dao-truc-tuyen.html",
    },
    {
        "source": "Lao Động",
        "title": "Chuyên mục Lừa đảo qua mạng",
        "url": "https://laodong.vn/tags/lua-dao-qua-mang-85957.ldo",
    },
    {
        "source": "Dân Trí",
        "title": "Kết quả tìm kiếm: lừa đảo ngân hàng",
        "url": "https://dantri.com.vn/tim-kiem/l%E1%BB%ABa+%C4%91%E1%BA%A3o+ng%C3%A2n+h%C3%A0ng.htm",
    },
]

ROBOT_QUOTES = [
    "Đừng bấm vào link lạ gửi qua SMS hoặc Zalo!",
    "Tuyệt đối không chia sẻ mã OTP cho bất kỳ ai!",
    "Chậm một nhịp, kiểm tra kỹ trước khi chuyển tiền!",
    "Ngân hàng không bao giờ hỏi mật khẩu qua điện thoại!",
]

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)


def _st_version() -> tuple[int, int]:
    parts = re.findall(r"\d+", st.__version__)[:2]
    return int(parts[0]), int(parts[1])


STRETCH = {"width": "stretch"} if _st_version() >= (1, 50) else {"use_container_width": True}


def h(markup: str) -> str:
    """Gộp HTML thành một dòng để Markdown không hiểu nhầm thụt lề là code block."""
    return icons_in(" ".join(line.strip() for line in markup.strip().splitlines()))


def esc(text) -> str:
    """Escape HTML (chống chèn mã từ nội dung/kết quả) và giữ xuống dòng."""
    return html.escape(str(text)).replace("\n", "<br>")


def defang(url: str) -> str:
    """Vô hiệu hóa link để người xem không bấm nhầm: http→hxxp, '.'→'[.]'."""
    return re.sub(r"^http", "hxxp", url, flags=re.I).replace(".", "[.]")


def normalize_phone(phone: str) -> str:
    """Chuẩn hóa số điện thoại để kiểm tra hợp lệ cơ bản."""
    digits = re.sub(r"\D+", "", phone or "")
    if digits.startswith("84") and len(digits) == 11:
        digits = "0" + digits[2:]
    return digits


def is_valid_vn_phone(phone: str) -> bool:
    norm = normalize_phone(phone)
    return bool(re.fullmatch(r"0\d{9}", norm))


LOG = logging.getLogger("safeguard")
DEMO_PASSWORD = os.environ.get("SAFEGUARD_DEMO_PASSWORD", "")  # đặt trong Secrets nếu muốn bật tài khoản demo
MIN_PASSWORD_LEN = 8

_MASK_RULES = [
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[email đã ẩn]"),
    (re.compile(r"\b\d{6,}\b"), "[số đã ẩn]"),
]


def mask_sensitive(text: str) -> str:
    """Che email và dãy số dài (OTP, số thẻ, số tài khoản, CCCD) trước khi lưu nhật ký."""
    out = str(text or "")
    for pattern, repl in _MASK_RULES:
        out = pattern.sub(repl, out)
    return out


def _hash_pw(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac("sha256", (password or "").encode(), salt.encode(), 120_000).hex()
    return f"{salt}${digest}"


def _verify_pw(password: str, stored: str) -> bool:
    try:
        salt, _ = stored.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(_hash_pw(password, salt), stored)


# ───────────────────────── HELPER ĐA PHƯƠNG THỨC (OCR / STT / MIC) ─────────────────────────
def extract_text_from_image(uploaded_file) -> tuple[bool, str]:
    try:
        from PIL import Image
        import pytesseract
    except Exception:
        return False, "Thiếu `pillow` hoặc `pytesseract`. Cài bằng: `pip install pillow pytesseract` và cài Tesseract OCR."

    try:
        img = Image.open(io.BytesIO(uploaded_file.getvalue()))
        text = pytesseract.image_to_string(img, lang="vie+eng").strip()
        if not text:
            text = pytesseract.image_to_string(img, lang="eng").strip()
        if not text:
            return False, "Không nhận diện được chữ rõ ràng trong ảnh. Hãy thử ảnh nét hơn hoặc nhập thủ công."
        return True, text
    except Exception as exc:  # noqa: BLE001
        LOG.error("OCR lỗi: %s", exc)
        return False, "Không đọc được chữ từ ảnh này. Hãy thử ảnh khác hoặc nhập nội dung thủ công."


def transcribe_audio_file(uploaded_file) -> tuple[bool, str]:
    try:
        import speech_recognition as sr
    except Exception:
        return False, "Thiếu `SpeechRecognition`. Cài bằng: `pip install SpeechRecognition`."

    raw_bytes = uploaded_file.getvalue()
    file_name = (uploaded_file.name or "").lower()
    recognizer = sr.Recognizer()

    try:
        if file_name.endswith(".wav"):
            with sr.AudioFile(io.BytesIO(raw_bytes)) as source:
                audio_data = recognizer.record(source)
        else:
            try:
                from pydub import AudioSegment
            except Exception:
                return False, "File `.mp3`/`.m4a`/`.ogg` cần `pydub` + `ffmpeg`, hoặc hãy tải lên file `.wav`."
            seg = AudioSegment.from_file(io.BytesIO(raw_bytes))
            wav_buf = io.BytesIO()
            seg.export(wav_buf, format="wav")
            wav_buf.seek(0)
            with sr.AudioFile(wav_buf) as source:
                audio_data = recognizer.record(source)

        transcript = recognizer.recognize_google(audio_data, language="vi-VN").strip()
        if not transcript:
            return False, "Không nhận diện được lời nói từ bản ghi âm."
        return True, transcript
    except Exception as exc:  # noqa: BLE001
        LOG.error("STT lỗi: %s", exc)
        return False, "Không chuyển được bản ghi âm thành văn bản. Hãy thử tệp .wav rõ tiếng hơn hoặc nhập thủ công."


MIC_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"></head><body style="margin:0">
        <div style="font-family: Inter, sans-serif; background:#F8FAFC; border:1px solid #CBD5E1; border-radius:12px; padding:10px 12px;">
          <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
            <button id="micStartBtn" type="button" onclick="startDictation()"
              style="background:#1D4ED8; color:#fff; border:none; border-radius:8px; padding:7px 12px; font-weight:600; cursor:pointer;">
              [[mic:#FFFFFF]] Bắt đầu nói (Mic)
            </button>
            <button id="micStopBtn" type="button" onclick="stopDictation()" disabled
              style="background:#E2E8F0; color:#0F172A; border:none; border-radius:8px; padding:7px 12px; font-weight:600; cursor:pointer;">
              [[square:#0F172A]] Dừng
            </button>
            <span id="micStatus" style="font-size:12px; color:#475569;">Hỗ trợ Chrome/Edge (vi-VN)</span>
          </div>
          <textarea id="micTranscript" rows="2" placeholder="Lời nói từ mic hiện tại đây và tự chuyển xuống ô đánh giá khi bạn bấm Dừng..."
            style="width:100%; margin-top:8px; border-radius:8px; border:1px solid #CBD5E1; padding:8px; font-size:13px; box-sizing:border-box;"></textarea>
        </div>
        <script>
          const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
          let recog = null;

          function startDictation() {
            const statusEl = document.getElementById("micStatus");
            if (!SpeechRecognition) {
              statusEl.innerText = "Trình duyệt chưa hỗ trợ Web Speech API. Hãy dùng file ghi âm bên dưới.";
              return;
            }
            let failed = "";
            recog = new SpeechRecognition();
            recog.lang = "vi-VN";
            recog.interimResults = true;
            recog.continuous = true;

            const area = document.getElementById("micTranscript");
            const baseText = area.value ? area.value + " " : "";

            recog.onresult = (event) => {
              let finalChunk = "";
              let interimChunk = "";
              for (let i = event.resultIndex; i < event.results.length; i++) {
                const txt = event.results[i][0].transcript;
                if (event.results[i].isFinal) finalChunk += txt + " ";
                else interimChunk += txt;
              }
              area.value = (baseText + finalChunk + interimChunk).trim();
            };

            recog.onerror = (e) => {
              failed = "Lỗi mic: " + e.error;
              statusEl.innerText = failed;
              document.getElementById("micStartBtn").disabled = false;
              document.getElementById("micStopBtn").disabled = true;
            };

            recog.onend = () => {
              document.getElementById("micStartBtn").disabled = false;
              document.getElementById("micStopBtn").disabled = true;
              const text = area.value.trim();
              if (text) {
                send("streamlit:setComponentValue", { value: { text: text, id: Date.now() }, dataType: "json" });
                statusEl.innerText = "Đã chuyển nội dung xuống ô đánh giá.";
              } else {
                statusEl.innerText = failed || "Chưa nghe được nội dung nào.";
              }
            };

            recog.start();
            statusEl.innerText = "Đang nghe tiếng Việt...";
            document.getElementById("micStartBtn").disabled = true;
            document.getElementById("micStopBtn").disabled = false;
          }

          function stopDictation() {
            if (recog) recog.stop();
          }

          // Giao tiếp với Streamlit
          function send(type, data) {
            window.parent.postMessage(Object.assign({ isStreamlitMessage: true, type: type }, data), "*");
          }
          let lastReset = null;
          window.addEventListener("message", (event) => {
            if (event.data.type !== "streamlit:render") return;
            const reset = event.data.args.reset;
            if (lastReset !== null && reset !== lastReset) document.getElementById("micTranscript").value = "";
            lastReset = reset;
          });
          send("streamlit:componentReady", { apiVersion: 1 });
          send("streamlit:setFrameHeight", { height: 150 });
        </script>
</body></html>"""


def render_live_mic_widget() -> None:
    """Ghi âm bằng Web Speech API (tiếng Việt) và tự điền lời nói vào ô đánh giá.

    Phải gọi TRƯỚC khi tạo st.text_area(key="input_text").
    """
    folder = os.path.join(tempfile.gettempdir(), "safeguard_mic")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "index.html"), "w", encoding="utf-8") as f:
        f.write(icons_in(MIC_HTML))
    mic = components.declare_component("safeguard_mic", path=folder)
    value = mic(reset=st.session_state.get("mic_reset", 0), key="live_mic", default=None)
    if value and value["id"] != st.session_state.get("mic_last_id"):
        st.session_state.mic_last_id = value["id"]
        st.session_state.input_text = value["text"][:MAX_CHARS]
        st.session_state.latest_result = None


# ───────────────────────── 2. GIAO DIỆN (CSS) ─────────────────────────
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@600;700;800&family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap');

:root{
  --primary:#1D4ED8; --primary-600:#2563EB; --secondary:#2563EB; --accent:#F59E0B;
  --bg:#F5F9FF; --surface:#FFFFFF; --border:rgba(59,130,246,.18); --text:#0F1F3D; --muted:#475569;
  --danger:#DC2626; --warning:#D97706; --safe:#059669;
  --radius:16px; --shadow:0 4px 16px rgba(15,23,42,.06);
  --font-display:'Space Grotesk','Plus Jakarta Sans','Be Vietnam Pro',system-ui,sans-serif;
  --font-body:'Plus Jakarta Sans','Be Vietnam Pro',system-ui,-apple-system,sans-serif;
  --bg-canvas:#F5F9FF;
  --surface-card:rgba(255,255,255,.96);
  --ink-primary:#0F1F3D;
  --ink-secondary:#475569;
  --border-subtle:rgba(59,130,246,.16);
  --accent-purple:#2563EB;
  --accent-orange:#f59e0b;
  color-scheme: light;
}
body{
  background:linear-gradient(135deg,#F5F9FF 0%,#EAF3FF 50%,#FFFFFF 100%);
  color:var(--ink-primary);
  font-family:var(--font-body);
  -webkit-font-smoothing:antialiased;
  -moz-osx-font-smoothing:grayscale;
  text-rendering:optimizeLegibility;
}
h1,h2,h3,.font-display{font-family:var(--font-display);letter-spacing:-.025em}

@keyframes softAurora{
  0%,100%{transform:translate(0,0) scale(1);opacity:.45}
  50%{transform:translate(20px,-16px) scale(1.06);opacity:.72}
}
@keyframes robotFloatSmooth{
  0%,100%{transform:translateY(0) rotate(-1deg)}
  50%{transform:translateY(-12px) rotate(1.2deg)}
}
@keyframes robotWaveSmooth{
  0%,100%{transform:rotate(0deg)}
  20%{transform:rotate(-20deg)}
  45%{transform:rotate(8deg)}
  70%{transform:rotate(-14deg)}
}
@keyframes robotHeadTilt{
  0%,100%{transform:rotate(0deg)}
  50%{transform:rotate(2.5deg)}
}
@keyframes eyeBlinkSmooth{
  0%,90%,100%{opacity:1}
  94%,96%{opacity:.12}
}
@keyframes haloSpin{
  0%{transform:rotate(0deg)}
  100%{transform:rotate(360deg)}
}
@keyframes marqueeHorizontal{
  0%{transform:translateX(0)}
  100%{transform:translateX(-50%)}
}
@keyframes bubbleBreath{
  0%,100%{transform:translateY(0)}
  50%{transform:translateY(-4px)}
}
.aurora-soft{animation:softAurora 10s ease-in-out infinite}
.robot-float-smooth{animation:robotFloatSmooth 4s cubic-bezier(.45,.05,.55,.95) infinite;will-change:transform}
.robot-wave-smooth{transform-origin:54px 124px;animation:robotWaveSmooth 2.6s ease-in-out infinite}
.robot-head-tilt{transform-origin:100px 98px;animation:robotHeadTilt 5s ease-in-out infinite}
.robot-eye-smooth{animation:eyeBlinkSmooth 4.6s ease-in-out infinite}
.robot-halo-spin{transform-origin:100px 104px;animation:haloSpin 18s linear infinite}
.bubble-breath{animation:bubbleBreath 3.5s ease-in-out infinite}
.sg-card{
  background:var(--surface-card);
  border:1px solid var(--border-subtle);
  box-shadow:0 18px 45px -18px rgba(29,78,216,.18),0 4px 14px -4px rgba(29,78,216,.06);
}
.mobile-marquee{display:flex;width:max-content;animation:marqueeHorizontal 26s linear infinite}
.mobile-marquee:hover{animation-play-state:paused}
.custom-ticker-scroll::-webkit-scrollbar{width:4px}
.custom-ticker-scroll::-webkit-scrollbar-track{background:transparent}
.custom-ticker-scroll::-webkit-scrollbar-thumb{background:rgba(59,130,246,.28);border-radius:9999px}
.news-panel{background:var(--surface-card);border:1px solid var(--border-subtle);border-radius:20px;padding:1.1rem;box-shadow:var(--shadow)}
.news-panel h3{margin:0 0 .8rem;color:var(--ink-primary)}
.robot-panel{min-height:210px;border-radius:20px;padding:1rem;display:flex;flex-direction:column;align-items:center;justify-content:center}
.robot-bubble{max-width:260px;margin-bottom:.6rem;padding:.65rem 1rem;border-radius:16px;background:#1D4ED8;color:#fff!important;text-align:center;font-size:.82rem;font-weight:700}

html, [data-testid="stMain"], section.main{scroll-behavior:smooth}

#MainMenu, footer, [data-testid="stToolbarActions"], [data-testid="stAppDeployButton"], [data-testid="stMainMenu"],
[data-testid="stDecoration"], [data-testid="stHeaderActionElements"]{display:none !important}

.stApp{background:linear-gradient(135deg,var(--bg-canvas) 0%,#EAF3FF 50%,#FFFFFF 100%);color:var(--ink-primary)}
.stApp p,.stApp label,.stApp li,.stApp textarea,.stApp input,.stApp button,
.stApp [data-testid="stMarkdownContainer"]{font-family:var(--font-body)}
.stApp p,.stApp li{line-height:1.6}
.block-container{max-width:1200px; padding:5.5rem 1.25rem 2rem}

.topbar{position:fixed; top:0; left:0; right:0; z-index:1000; background:rgba(255,255,255,.94);
  backdrop-filter:blur(8px); border-bottom:1px solid var(--border)}
.topbar-inner{max-width:1200px; margin:0 auto; padding:.7rem 1.25rem; display:flex; align-items:center; gap:1.25rem}
.brand{display:flex; align-items:center; gap:.55rem; font:700 1.15rem 'Be Vietnam Pro',sans-serif;
  color:var(--primary) !important; text-decoration:none !important}
.brand-logo{display:grid; place-items:center; width:34px; height:34px; border-radius:10px;
  background:linear-gradient(135deg,var(--primary),var(--primary-600)); font-size:1.05rem}
.nav-links{display:flex; gap:1.5rem; margin-left:auto}
.nav-links a,.menu a{color:var(--muted) !important; font-weight:500; text-decoration:none !important; transition:color .2s}
.nav-links a:hover,.menu a:hover{color:var(--primary) !important}
.topbar-right{display:flex; align-items:center; gap:.75rem}
.cta{background:var(--primary); color:#fff !important; font-weight:700; padding:.55rem 1.1rem;
  border-radius:999px; text-decoration:none !important; transition:transform .2s, box-shadow .2s}
.cta:hover{transform:translateY(-1px); box-shadow:0 6px 14px rgba(29,78,216,.3)}
.nav-mobile{display:none; position:relative}
.nav-mobile summary{list-style:none; cursor:pointer; font-size:1.4rem; color:var(--primary); padding:0 .3rem}
.nav-mobile summary::-webkit-details-marker{display:none}
.menu{position:absolute; right:0; top:2.4rem; min-width:190px; background:#fff; border:1px solid var(--border);
  border-radius:12px; box-shadow:var(--shadow); padding:.5rem; display:flex; flex-direction:column}
.menu a{padding:.6rem .75rem; border-radius:8px}

.hero{background:rgba(255,255,255,.96); border:1px solid var(--border); border-radius:28px; padding:2.2rem 2.4rem;
  margin-bottom:1.25rem; box-shadow:0 18px 45px -18px rgba(29,78,216,.22),0 4px 14px -4px rgba(29,78,216,.08)}
.hero-badge{display:inline-block; background:#EFF6FF; border:1px solid rgba(59,130,246,.25); color:#1D4ED8 !important;
  font-size:.8rem; font-weight:700; padding:.3rem .85rem; border-radius:999px; margin-bottom:.9rem}
.hero .brand{font:700 3.2rem/1.05 var(--font-display); letter-spacing:-.03em; margin:0 0 .7rem; padding:0;
  background:linear-gradient(90deg,#1D4ED8,#0284C7 60%,#0EA5E9); -webkit-background-clip:text; background-clip:text;
  -webkit-text-fill-color:transparent; color:#1D4ED8}
.hero p{color:var(--muted) !important; font-size:1.08rem; max-width:680px; margin:0 0 1.3rem}
.hero-actions{display:flex; flex-wrap:wrap; gap:.7rem; margin-bottom:1.1rem}
.hero .cta{background:linear-gradient(135deg,#1D4ED8,#2563EB 55%,#0EA5E9); color:#fff !important; border-radius:14px;
  padding:.7rem 1.4rem; box-shadow:0 10px 22px -8px rgba(29,78,216,.5)}
.btn-ghost{border:1px solid rgba(37,99,235,.4); color:#1D4ED8 !important; padding:.65rem 1.2rem; border-radius:14px;
  text-decoration:none !important; font-weight:600; transition:background .2s}
.btn-ghost:hover{background:#EFF6FF}
.chips{display:flex; flex-wrap:wrap; gap:.5rem}
.chip{background:#EFF6FF; color:#1D4ED8 !important; font-size:.85rem; font-weight:500; padding:.3rem .75rem; border-radius:999px}
@media (max-width:760px){.hero{padding:1.5rem 1.2rem} .hero .brand{font-size:2.3rem}}

.grid3{display:grid; grid-template-columns:repeat(3,1fr); gap:1rem; margin:0 0 1.6rem}
.feature{background:var(--surface); border:1px solid var(--border); border-radius:var(--radius);
  padding:1.1rem 1.25rem; box-shadow:var(--shadow); transition:transform .2s, box-shadow .2s}
.feature:hover{transform:translateY(-2px); box-shadow:0 10px 24px rgba(15,23,42,.1)}
.feature-icon{font-size:1.5rem; margin-bottom:.35rem}
.feature h3{font:700 1.05rem 'Be Vietnam Pro',sans-serif; color:var(--text); margin:0 0 .3rem; padding:0}
.feature p{color:var(--muted) !important; font-size:.95rem; margin:0}
.step-no{display:inline-grid; place-items:center; width:30px; height:30px; border-radius:50%;
  background:var(--primary); color:#fff; font-weight:700; margin-bottom:.5rem}

.section-head{margin:1.4rem 0 1rem; scroll-margin-top:90px}
.section-head h2{font:700 1.5rem 'Be Vietnam Pro',sans-serif; color:var(--text); margin:0 0 .25rem; padding:0}
.section-head p{color:var(--muted) !important; margin:0}
.step-label{font-weight:600; color:var(--primary); font-size:.95rem; margin:.2rem 0 .35rem}

[data-testid="stVerticalBlockBorderWrapper"]{background:var(--surface); border:1px solid var(--border) !important;
  border-radius:var(--radius) !important; box-shadow:var(--shadow); padding:.35rem .4rem}

.stTextArea textarea{font-size:1rem; line-height:1.6; border-radius:12px}
div[data-baseweb="textarea"], div[data-baseweb="select"] > div{border-radius:12px !important}
.stButton > button{min-height:48px; border-radius:12px; font-weight:600; transition:all .2s ease;
  border:1px solid var(--border); background:#fff}
.stButton > button:hover{border-color:var(--primary); color:var(--primary)}
.stButton > button[kind="primary"], .stButton > button[data-testid="stBaseButton-primary"]{
  background:linear-gradient(135deg,var(--primary),var(--primary-600)); border:0;
  box-shadow:0 6px 16px rgba(11,58,111,.25)}
.stButton > button[kind="primary"] *, .stButton > button[data-testid="stBaseButton-primary"] *{color:#fff !important}
.stButton > button[kind="primary"]:hover, .stButton > button[data-testid="stBaseButton-primary"]:hover{
  transform:translateY(-1px); box-shadow:0 10px 22px rgba(11,58,111,.32)}
.stButton > button:focus-visible{outline:3px solid var(--accent); outline-offset:2px}
.stButton > button:disabled{opacity:.5; cursor:not-allowed}

.account-title{font-weight:700; color:var(--text); font-size:.98rem}
.account-sub{color:var(--muted) !important; font-size:.9rem; margin:.15rem 0 0}

.result-top{display:flex; gap:1.1rem; align-items:center; flex-wrap:wrap; margin-bottom:1rem}
.gauge{width:124px; height:124px; border-radius:50%; display:grid; place-items:center; flex:none}
.gauge-inner{width:96px; height:96px; border-radius:50%; background:#fff; display:flex; flex-direction:column;
  align-items:center; justify-content:center; line-height:1}
.gauge-num{font:800 2rem 'Be Vietnam Pro',sans-serif; color:var(--text)}
.gauge-max{font-size:.8rem; color:var(--muted); margin-top:.25rem}
.status-box{flex:1; min-width:220px; border-radius:14px; padding:1rem 1.15rem; border:1.5px solid}
.status-danger{background:#FEF2F2; border-color:var(--danger); color:#7F1D1D}
.status-warning{background:#FFFBEB; border-color:var(--warning); color:#78350F}
.status-safe{background:#F0FDF4; border-color:var(--safe); color:#064E3B}
.status-label{font:800 1.2rem 'Be Vietnam Pro',sans-serif; margin:0 0 .25rem}
.status-desc{font-size:.95rem; margin:0; color:inherit !important}
.sub-title{font-weight:700; color:var(--text); margin:1rem 0 .5rem}
.reason-item{background:#F8FAFC; border:1px solid var(--border); border-left:4px solid var(--secondary);
  border-radius:10px; padding:.7rem .95rem; margin-bottom:.55rem; font-size:.96rem; color:#1E293B; line-height:1.5}
.url-item{background:#F8FAFC; border:1px dashed #94A3B8; border-radius:10px; padding:.55rem .8rem;
  margin-bottom:.4rem; font-size:.9rem; word-break:break-all}
.url-item code{color:#9A3412}
.advice-card{background:#EFF6FF; border:1px solid #BFDBFE; border-radius:12px; padding:1rem 1.15rem;
  color:var(--text); font-size:.97rem; line-height:1.6}
.meta{color:var(--muted); font-size:.85rem; margin-top:.8rem}
.empty-state{text-align:center; padding:2.4rem 1.2rem; border:1.5px dashed #CBD5E1; border-radius:14px;
  background:#F8FAFC; color:var(--muted)}
.empty-state h4{color:var(--text); margin:.5rem 0 .35rem}

.site-footer{margin-top:2.2rem; background:#0B3A75; color:#CBD5E1; border-radius:20px; padding:1.8rem 2rem}
.footer-grid{display:grid; grid-template-columns:1.6fr 1fr 1.2fr; gap:1.5rem}
.site-footer h4{color:#fff !important; font:700 1rem 'Be Vietnam Pro',sans-serif; margin:0 0 .6rem; padding:0}
.site-footer p,.site-footer a,.site-footer li{color:#CBD5E1 !important; font-size:.92rem; margin:.15rem 0}
.site-footer a{text-decoration:none !important}
.site-footer a:hover{color:#fff !important}
.site-footer ul{list-style:none; padding:0; margin:0}
.copyright{border-top:1px solid rgba(255,255,255,.14); margin-top:1.2rem; padding-top:.9rem; font-size:.82rem}

@media (max-width:768px){
  .nav-links{display:none}
  .nav-mobile{display:block}
  .topbar-right{margin-left:auto}
  .hero{padding:1.5rem 1.2rem} .hero h1{font-size:1.55rem}
  .grid3,.footer-grid{grid-template-columns:1fr}
  .block-container{padding-top:5rem}
}
a:focus-visible,summary:focus-visible,.cta:focus-visible,.btn-ghost:focus-visible{outline:3px solid var(--accent); outline-offset:3px; border-radius:8px}
.demo-note{background:#FFF7E6; border:1px solid #FCD9A0; color:#7A4B00; border-radius:12px; padding:.65rem .95rem;
  font-size:.9rem; margin:.2rem 0 1rem}
.help-card{background:#FFF1F2; border:1px solid #FECDD3; border-radius:12px; padding:.9rem 1.1rem; color:#7F1D1D;
  font-size:.95rem; line-height:1.55; margin-top:.7rem}
@media (prefers-reduced-motion:reduce){*{transition:none !important; scroll-behavior:auto !important}}

header[data-testid="stHeader"]{background:transparent !important; height:0 !important; min-height:0 !important}
[data-testid="stSidebarCollapsedControl"]{position:fixed; top:.8rem; left:.6rem; z-index:1100}
[data-testid="stSidebar"]{background:rgba(255,255,255,.94); border-right:1px solid var(--border)}
[data-testid="stSidebar"] [data-testid="stSidebarContent"],[data-testid="stSidebar"] > div:first-child{padding-top:4.4rem}
@media (min-width:900px){[data-testid="stSidebar"]{min-width:330px !important; max-width:340px !important}}
@media (max-width:900px){.topbar-inner{padding-left:3.2rem}}
.side-title{display:flex; align-items:center; gap:.6rem; font:700 .82rem var(--font-display); letter-spacing:.14em; color:var(--primary); margin:.2rem 0 .6rem}
.side-dot{width:.6rem; height:.6rem; border-radius:50%; background:#0284C7; display:inline-block}
.hero{display:grid; grid-template-columns:1.25fr .75fr; gap:1rem; align-items:center}
.hero-art{display:flex; flex-direction:column; align-items:center; gap:.7rem}
.bubble{position:relative; background:#1D4ED8; color:#fff; font-weight:600; font-size:.95rem; line-height:1.35; text-align:center;
  padding:.8rem 1.1rem; border-radius:16px; max-width:250px; box-shadow:0 10px 24px -10px rgba(29,78,216,.6)}
.bubble::after{content:""; position:absolute; left:50%; bottom:-8px; width:16px; height:16px; background:#1D4ED8;
  transform:translateX(-50%) rotate(45deg); border-radius:3px}
.robot{width:230px; max-width:100%; height:auto; animation:robotFloat 4s ease-in-out infinite}
.robot .halo{transform-origin:120px 130px; animation:haloSpin 22s linear infinite}
.robot .eyes{animation:eyeBlink 4.6s ease-in-out infinite}
@keyframes robotFloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-10px)}}
@keyframes haloSpin{to{transform:rotate(360deg)}}
@keyframes eyeBlink{0%,90%,100%{opacity:1}94%,96%{opacity:.15}}
@media (prefers-reduced-motion:reduce){.robot,.robot .halo,.robot .eyes{animation:none !important}}
@media (max-width:760px){.hero{grid-template-columns:1fr} .hero-art{order:-1}}
/* Thanh trên cùng cao cố định, cột trái nằm bên dưới để không che logo */
.topbar{height:4rem}
.topbar-inner{height:100%; box-sizing:border-box; padding-left:3.5rem}
[data-testid="stSidebar"]{top:4rem !important; height:calc(100dvh - 4rem) !important}
[data-testid="stSidebar"] [data-testid="stSidebarContent"],[data-testid="stSidebar"] > div:first-child{padding-top:0}
/* Khi đóng, không giữ chiều rộng tối thiểu */
[data-testid="stSidebar"][aria-expanded="false"],[data-testid="stSidebar"][data-collapsed="true"]{min-width:0 !important; max-width:0 !important}
/* Nút đóng luôn hiện, nút mở nằm ở góc trái thanh trên */
[data-testid="stSidebarCollapseButton"]{visibility:visible !important; display:inline-flex !important}
[data-testid="stExpandSidebarButton"],[data-testid="stSidebarCollapsedControl"],[data-testid="collapsedControl"]{
  position:fixed !important; top:.9rem; left:.6rem; z-index:1000001; visibility:visible !important}
@media (max-width:480px){.topbar-inner{gap:.5rem; padding-right:.6rem} .topbar .brand{font-size:.95rem; white-space:nowrap}
  .topbar .cta{font-size:.8rem; padding:.4rem .7rem; white-space:nowrap}}
.stTabs [data-baseweb="tab-highlight"]{background:var(--primary) !important}
.stTabs [aria-selected="true"], .stTabs [aria-selected="true"] p{color:var(--primary) !important}
.robot{cursor:pointer} .robot:focus:not(:focus-visible){outline:none}
.robot:focus-visible{outline:3px solid var(--accent); border-radius:16px}
/* ── Tinh chỉnh giao diện ── */
:root{--line:#E2E8F0; --shadow:0 1px 2px rgba(15,31,61,.05), 0 8px 24px rgba(15,31,61,.05)}
.stApp{background:#F7F9FC !important}
.topbar{background:#FFFFFF; border-bottom:1px solid var(--line); box-shadow:0 1px 3px rgba(15,31,61,.04)}
.topbar-inner{max-width:none; padding-right:19rem}
.nav-links a{font-size:.92rem}
.st-key-topauth{position:fixed; top:.75rem; right:1.25rem; width:16rem !important; z-index:1002}
.st-key-topauth [data-testid="stHorizontalBlock"]{flex-wrap:nowrap; gap:.5rem}
.st-key-topauth [data-testid="stColumn"]{min-width:0 !important}
.stButton button, .stFormSubmitButton button{border-radius:10px !important; font-weight:600; min-height:2.5rem; white-space:nowrap}
.stButton button[data-testid="stBaseButton-secondary"]{border:1px solid var(--line); background:#fff}
.stButton button[data-testid="stBaseButton-secondary"]:hover{border-color:var(--primary); color:var(--primary)}
.hero{background:linear-gradient(135deg,#FFFFFF 40%,#EFF6FF) !important; border:1px solid var(--line) !important;
  border-radius:20px !important; box-shadow:var(--shadow) !important}
.hero h1.brand{letter-spacing:-.02em}
.feature{border:1px solid var(--line) !important; border-radius:16px !important; box-shadow:var(--shadow) !important}
.section-head h2{letter-spacing:-.015em}
[data-testid="stVerticalBlockBorderWrapper"]{border-radius:16px}
[data-testid="stExpander"] details{background:#fff; border-color:var(--line); border-radius:12px}
[data-testid="stSidebar"]{background:#FFFFFF !important; border-right:1px solid var(--line)}
.site-footer{border-radius:20px !important}
/* Bảng tin */
.board-head{display:flex; align-items:center; gap:.75rem; padding:1rem; border-radius:14px; color:#fff;
  background:linear-gradient(135deg,#0B1F3F,#1E40AF); box-shadow:0 10px 22px rgba(11,31,63,.22)}
.board-head strong{display:block; color:#fff; font-size:1rem}
.board-head small{display:block; color:#BFDBFE; font-size:.74rem; line-height:1.4}
.board-icon{flex:none; width:2.5rem; height:2.5rem; border-radius:12px; display:grid; place-items:center;
  background:rgba(255,255,255,.14); font-size:1.15rem}
[data-testid="stSidebar"] [role="tablist"]{gap:.25rem; background:#F1F5F9; border-radius:12px; padding:.25rem; width:100%}
[data-testid="stSidebar"] [role="tab"]{flex:1; justify-content:center; border-radius:9px; height:2.1rem; margin:0}
[data-testid="stSidebar"] [role="tab"][aria-selected="true"]{background:#fff; box-shadow:0 1px 4px rgba(15,31,61,.14)}
[data-testid="stSidebar"] [data-baseweb="tab-highlight"], [data-testid="stSidebar"] [data-baseweb="tab-border"],
[data-testid="stSidebar"] .react-aria-SelectionIndicator{display:none !important}
.case{--tone:#B45309; --soft:#FEF3C7; background:#fff; border:1px solid #E2E8F0; border-radius:12px; margin-bottom:.55rem;
  transition:border-color .15s, box-shadow .15s}
.case.danger{--tone:#B91C1C; --soft:#FEE2E2}
.case:hover, .case[open]{border-color:#BFDBFE; box-shadow:0 6px 18px rgba(15,31,61,.08)}
.case summary{display:flex; align-items:center; gap:.65rem; padding:.7rem; cursor:pointer; list-style:none}
.case summary::-webkit-details-marker{display:none}
.case-icon{flex:none; width:2.2rem; height:2.2rem; border-radius:10px; display:grid; place-items:center; background:var(--soft)}
.case-title{flex:1; font-size:.84rem; font-weight:600; line-height:1.4; color:#0F1F3D}
.case-title small{display:block; font-size:.68rem; font-weight:700; color:var(--tone)}
.case-arrow{flex:none; transition:transform .2s}
.case[open] .case-arrow{transform:rotate(180deg)}
.case-body{padding:0 .75rem .75rem}
.case-body p{font-size:.8rem !important; line-height:1.6; margin:0 !important; color:#475569}
.case-body p.case-advice{margin-top:.6rem !important; border-left:3px solid #059669; background:#F0FDF4; padding:.5rem .65rem;
  border-radius:0 8px 8px 0; color:#14532D}
.case-advice b{display:block; font-size:.72rem}
.help-box{margin-top:.5rem; padding:.9rem; border-radius:12px; background:#EFF6FF; border:1px solid #BFDBFE}
.help-box strong{color:#0B1F3F; font-size:.9rem}
.help-box p{font-size:.78rem !important; margin:.25rem 0 .6rem !important; color:#475569}
.help-box div{display:flex; gap:.4rem; flex-wrap:wrap}
.help-box a{background:#fff; border:1px solid #BFDBFE; border-radius:8px; padding:.35rem .6rem; font-size:.76rem;
  font-weight:700; color:#0B1F3F !important; text-decoration:none !important}
.press-item{display:flex; align-items:center; gap:.65rem; padding:.7rem; margin-bottom:.55rem; background:#fff;
  border:1px solid #E2E8F0; border-radius:12px; text-decoration:none !important; color:#0F1F3D !important;
  font-size:.82rem; line-height:1.4; transition:transform .15s, border-color .15s}
.press-item:hover{transform:translateX(3px); border-color:#93C5FD}
.press-badge{flex:none; width:2.2rem; height:2.2rem; border-radius:10px; display:grid; place-items:center;
  background:#EFF6FF; color:#1D4ED8; font-weight:800}
.press-text{flex:1}
.press-text small{display:block; font-size:.68rem; font-weight:700; color:#64748B}
/* Chân trang toàn chiều ngang */
.stMainBlockContainer, [data-testid="stMainBlockContainer"]{padding-bottom:0 !important}
.site-footer{margin:4rem 0 0 !important; padding:2.75rem 0 1.5rem !important; border-radius:0 !important;
  background:#0B1F3F !important; box-shadow:0 0 0 100vmax #0B1F3F; clip-path:inset(0 -100vmax); color:#CBD5E1}
.site-footer p, .site-footer li{color:#CBD5E1 !important; font-size:.87rem !important; line-height:1.7}
.site-footer a{color:#CBD5E1 !important; text-decoration:none !important}
.site-footer a:hover{color:#fff !important; text-decoration:underline !important}
.footer-cta{display:flex; flex-wrap:wrap; gap:1rem; align-items:center; justify-content:space-between;
  padding-bottom:2rem; margin-bottom:2rem; border-bottom:1px solid #223A5E}
.footer-cta h3{color:#fff !important; font-size:1.35rem; margin:0; padding:0}
.footer-cta p{margin:.2rem 0 0 !important}
.site-footer .footer-cta a{background:#fff; color:#0B1F3F !important; font-weight:700; border-radius:10px; padding:.65rem 1.3rem}
.site-footer .footer-grid{display:grid; grid-template-columns:2fr 1fr 1fr 1.2fr; gap:2rem}
.footer-logo{display:flex; align-items:center; gap:.6rem; color:#fff; font-weight:800; font-size:1.15rem; margin-bottom:.75rem}
.footer-logo span{width:2.1rem; height:2.1rem; border-radius:10px; background:#2563EB; display:grid; place-items:center}
.site-footer h4{color:#fff !important; font-size:.92rem !important; font-weight:700; margin:0 0 .75rem; padding:0}
.site-footer ul{list-style:none; margin:0; padding:0}
.site-footer li{margin:0 0 .25rem !important; padding:0 !important}
.site-footer .copyright{display:flex; flex-wrap:wrap; justify-content:space-between; gap:.5rem;
  margin-top:2rem; padding-top:1.25rem; border-top:1px solid #223A5E; font-size:.78rem; color:#94A3B8}
@media (max-width:900px){.site-footer .footer-grid{grid-template-columns:1fr 1fr} .footer-brand{grid-column:1 / -1}}
/* Thanh cảnh báo chạy ngang */
.ticker{position:fixed; top:4rem; left:0; right:0; height:2.5rem; z-index:999; display:flex; align-items:center;
  background:#fff; border-bottom:2px solid #B91C1C; padding:0 1.25rem; box-shadow:0 3px 8px rgba(15,31,61,.06)}
.ticker-label{flex:none; display:flex; gap:.4rem; align-items:center; padding-right:.9rem; color:#B91C1C; font-weight:800; font-size:.9rem}
.ticker-window{flex:1; overflow:hidden; white-space:nowrap}
.ticker-track{display:inline-flex; animation:tickerRun 55s linear infinite}
.ticker:hover .ticker-track{animation-play-state:paused}
.ticker-set{display:flex}
.tick{padding-right:2rem; font-size:.88rem; color:#1E293B}
.tick::after{content:"•"; color:#B91C1C; margin-left:2rem}
@keyframes tickerRun{to{transform:translateX(-50%)}}
[data-testid="stSidebar"]{top:6.5rem !important; height:calc(100dvh - 6.5rem) !important}
[data-testid="stMainBlockContainer"], .stMainBlockContainer{margin-top:2.5rem}
html{scroll-padding-top:7rem}
@media (max-width:600px){.ticker{padding:0 .6rem} .ticker-label span{display:none}}
/* Robot sinh động */
.robot{overflow:visible; filter:drop-shadow(0 14px 18px rgba(29,78,216,.22))}
.robot .arm{transform-origin:90px 172px; animation:wave 2.4s ease-in-out infinite}
.robot .halo{animation-duration:14s}
.robot .antenna{animation:blinkLamp 1.2s ease-in-out infinite}
.robot .eyes{transform-box:fill-box; transform-origin:center; animation:blink 3.6s infinite}
.robot .look{transition:transform .12s}
.robot:hover{animation:wiggle .7s ease-in-out infinite}
.robot.jump{animation:jump .6s ease}
.bubble.pop{animation:pop .45s ease}
@keyframes wave{0%,55%,100%{transform:rotate(0)}65%{transform:rotate(18deg)}75%{transform:rotate(-8deg)}85%{transform:rotate(14deg)}}
@keyframes blinkLamp{50%{opacity:.35}}
@keyframes blink{0%,92%,100%{transform:scaleY(1)}95%{transform:scaleY(.1)}}
@keyframes wiggle{25%{transform:rotate(-4deg)}75%{transform:rotate(4deg)}}
@keyframes jump{30%{transform:translateY(-22px) scale(1.05)}65%{transform:translateY(3px) scale(.97)}}
@keyframes pop{0%{transform:scale(.8); opacity:.3}60%{transform:scale(1.06)}100%{transform:scale(1)}}
@media (prefers-reduced-motion:reduce){
  .robot, .robot *, .bubble{animation:none !important}
  .ticker-track{animation:none} .ticker-window{overflow-x:auto} .ticker-set[aria-hidden]{display:none}
}
/* Nền động: các vệt màu trôi chậm và lưới mờ */
.stApp{isolation:isolate}
.stApp::before, .stApp::after{content:""; position:fixed; pointer-events:none; z-index:-1}
.stApp::before{inset:-20%;
  background:
    radial-gradient(circle at 25% 30%, rgba(59,130,246,.34), transparent 28%),
    radial-gradient(circle at 75% 25%, rgba(56,189,248,.34), transparent 26%),
    radial-gradient(circle at 60% 75%, rgba(99,102,241,.22), transparent 30%),
    radial-gradient(circle at 25% 80%, rgba(45,212,191,.24), transparent 24%);
  animation:aurora 12s ease-in-out infinite alternate}
.stApp::after{left:-50%; width:200%; bottom:0; height:34vh; opacity:.6;
  background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 800 200' preserveAspectRatio='none'%3E%3Cpath d='M0 110C100 40 300 180 400 110S700 40 800 110V200H0Z' fill='%233B82F6' fill-opacity='.13'/%3E%3Cpath d='M0 140C150 90 250 190 400 140S650 90 800 140V200H0Z' fill='%230EA5E9' fill-opacity='.13'/%3E%3C/svg%3E") repeat-x 0 bottom / 50% 100%;
  animation:waveRun 16s linear infinite}
.st-key-bgfx{position:absolute !important; width:0; height:0; overflow:hidden}
[data-testid="stAppViewContainer"], [data-testid="stMain"]{background:transparent !important}
@keyframes aurora{0%{transform:translate(-6%,-3%) scale(1)}50%{transform:translate(5%,4%) scale(1.12) rotate(5deg)}
  100%{transform:translate(-2%,7%) scale(1.04) rotate(-4deg)}}
@keyframes waveRun{to{transform:translateX(25%)}}
@media (prefers-reduced-motion:reduce){.stApp::before, .stApp::after{animation:none}}
/* Trang đăng nhập / đăng ký */
.st-key-authpage{max-width:460px; margin:1.5rem auto 3rem}
.auth-head{text-align:center; margin:.5rem 0}
.auth-head h1{font-size:1.75rem; margin:0; padding:0; color:#0F1F3D}
.auth-head p{color:#475569; margin:.35rem 0 0}
.st-key-authpage [data-testid="stForm"]{background:#fff; border:1px solid var(--line); border-radius:16px;
  padding:1.5rem; box-shadow:var(--shadow)}
@media (max-width:700px){
  .topbar-inner{padding-right:13.5rem} .topbar .nav-links{display:none}
  .st-key-topauth{right:.5rem; width:12rem !important}
  .st-key-topauth button{padding:.25rem .4rem; font-size:.8rem}
}
@media (max-width:420px){.topbar .brand > span:last-child{display:none}}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


def news_icon(title: str) -> str:
    low = title.lower()
    for word, icon in (("otp", "key-round"), ("link", "link"), ("sms", "message-square-warning")):
        if word in low:
            return icon
    return "triangle-alert"


def render_ticker() -> None:
    """Thanh cảnh báo chạy ngang ngay dưới thanh điều hướng."""
    items = "".join(
        f'<span class="tick"><b>{esc(i["title"])}.</b> {esc(i["advice"])}</span>' for i in SCAM_NEWS_DATA
    )
    st.markdown(h(f"""
        <div class="ticker" role="region" aria-label="Cảnh báo mới">
          <div class="ticker-label">[[siren:#B91C1C]] <span>CẢNH BÁO MỚI:</span></div>
          <div class="ticker-window"><div class="ticker-track">
            <div class="ticker-set">{items}</div><div class="ticker-set" aria-hidden="true">{items}</div>
          </div></div>
        </div>
    """), unsafe_allow_html=True)


def render_safety_news() -> None:
    """Bảng tin cảnh báo hiển thị ở cột trái."""
    levels = {"danger": "Rủi ro cao", "warning": "Cần cảnh giác"}
    with st.sidebar:
        st.markdown(h("""
            <div class="board-head">
              <span class="board-icon">[[shield-alert:#FFFFFF]]</span>
              <div><strong>Trung tâm cảnh báo</strong><small>Chiêu trò lừa đảo ngân hàng cần biết</small></div>
            </div>
        """), unsafe_allow_html=True)
        news_tab, press_tab = st.tabs(["Chiêu trò", "Báo chí"])

        with news_tab:
            items = "".join(h(f"""
                <details class="case {esc(item['type'])}" {'open' if n == 0 else ''}>
                  <summary>
                    <span class="case-icon">[[{news_icon(item['title'])}:{'#B91C1C' if item['type'] == 'danger' else '#B45309'}]]</span>
                    <span class="case-title"><small>{levels.get(item['type'], 'Lưu ý')}</small>{esc(item['title'])}</span>
                    <span class="case-arrow">[[chevron-down:#64748B]]</span>
                  </summary>
                  <div class="case-body">
                    <p>{esc(item['summary'])}</p>
                    <p class="case-advice"><b>Nên làm</b>{esc(item['advice'])}</p>
                  </div>
                </details>
            """) for n, item in enumerate(SCAM_NEWS_DATA))
            st.markdown(f'<div class="news-list">{items}</div>', unsafe_allow_html=True)
            st.markdown(h("""
                <div class="help-box">
                  <strong>Nghi mình vừa bị lừa?</strong>
                  <p>Gọi ngân hàng để khóa thẻ, tài khoản rồi trình báo công an.</p>
                  <div><a href="tel:113">[[phone-call:#0B1F3F]] Công an 113</a></div>
                </div>
            """), unsafe_allow_html=True)

        with press_tab:
            links = "".join(h(f"""
                <a class="press-item" href="{esc(item['url'])}" target="_blank" rel="noopener noreferrer">
                  <span class="press-badge">{esc(item['source'][0])}</span>
                  <span class="press-text"><small>{esc(item['source'])}</small>{esc(item['title'])}</span>
                  [[external-link:#94A3B8]]
                </a>
            """) for item in PRESS_NEWS_DATA)
            st.markdown(f'<div class="news-list">{links}</div>', unsafe_allow_html=True)


# ───────────────────────── 3. TRẠNG THÁI PHIÊN & CƠ SỞ DỮ LIỆU ─────────────────────────
def _init_storage() -> None:
    if DB_AVAILABLE and db is not None:
        try:
            db.init_db()
        except Exception:  # noqa: BLE001
            pass

    if "mem_users" not in st.session_state:
        st.session_state.mem_users = {}
        if DEMO_PASSWORD:
            st.session_state.mem_users["demo@safeguard.ai"] = {
                "id": None,
                "email": "demo@safeguard.ai",
                "full_name": "Người dùng Demo",
                "password_hash": _hash_pw(DEMO_PASSWORD),
                "relative_name": "Người thân",
                "relative_phone": "0901234567",
                "auto_alert": True,
            }
    if "current_user_email" not in st.session_state:
        st.session_state.current_user_email = None
    if "view" not in st.session_state:
        st.session_state.view = "home"
    if "mem_history" not in st.session_state:
        st.session_state.mem_history = []
    if "mem_alerts" not in st.session_state:
        st.session_state.mem_alerts = []


def _get_active_user() -> tuple[str | None, dict | None]:
    _init_storage()
    email = st.session_state.current_user_email
    if not email:
        return None, None

    if DB_AVAILABLE and db is not None:
        try:
            profile = db.get_user_profile(email)
            if profile:
                return email, profile
        except Exception:  # noqa: BLE001
            pass

    rec = st.session_state.mem_users.get(email)
    if not rec:
        return None, None
    return email, rec


def _register_user_persisted(
    full_name: str, email: str, password: str, rel_name: str, rel_phone: str, auto_alert: bool
) -> tuple[bool, str]:
    _init_storage()
    clean_email = (email or "").strip().lower()
    phone_clean = normalize_phone(rel_phone)
    rel_name_clean = (rel_name or "").strip() or "Người thân"
    full_name_clean = (full_name or "").strip() or "Người dùng mới"

    if not clean_email or "@" not in clean_email:
        return False, "Vui lòng nhập địa chỉ email hợp lệ."
    if len(password or "") < MIN_PASSWORD_LEN:
        return False, f"Mật khẩu cần ít nhất {MIN_PASSWORD_LEN} ký tự."
    if (rel_phone or "").strip() and not is_valid_vn_phone(rel_phone):
        return False, "Số điện thoại người thân chưa đúng định dạng (ví dụ: 0912345678)."

    if DB_AVAILABLE and db is not None:
        try:
            ok, msg = db.create_user(
                email=clean_email,
                password=password,
                full_name=full_name_clean,
                relative_name=rel_name_clean,
                relative_phone=phone_clean,
                auto_alert=auto_alert,
            )
            if ok:
                st.session_state.current_user_email = clean_email
            return ok, msg
        except Exception as exc:  # noqa: BLE001
            LOG.error("DB đăng ký lỗi: %s", exc)
            return False, "Chưa thể tạo tài khoản lúc này. Vui lòng thử lại sau."

    if clean_email in st.session_state.mem_users:
        return False, "Email này đã được đăng ký."
    st.session_state.mem_users[clean_email] = {
        "id": None,
        "email": clean_email,
        "full_name": full_name_clean,
        "password_hash": _hash_pw(password),
        "relative_name": rel_name_clean,
        "relative_phone": phone_clean,
        "auto_alert": bool(auto_alert and phone_clean),
    }
    st.session_state.current_user_email = clean_email
    return True, "Đăng ký tài khoản thành công!"


def _login_failed() -> None:
    n = st.session_state.get("login_fails", 0) + 1
    st.session_state.login_fails = n
    if n >= 5:
        st.session_state.login_locked_until = time.time() + 60
        st.session_state.login_fails = 0


def _login_user_persisted(email: str, password: str) -> tuple[bool, str]:
    _init_storage()
    clean_email = (email or "").strip().lower()
    locked_until = st.session_state.get("login_locked_until", 0)
    if locked_until > time.time():
        return False, f"Bạn đã nhập sai nhiều lần. Vui lòng thử lại sau {int(locked_until - time.time())} giây."

    if DB_AVAILABLE and db is not None:
        try:
            ok, msg, profile = db.authenticate_user(clean_email, password or "")
            if ok and profile:
                st.session_state.current_user_email = profile["email"]
                st.session_state.login_fails = 0
            elif not ok:
                _login_failed()
            return ok, msg
        except Exception:  # noqa: BLE001
            pass

    rec = st.session_state.mem_users.get(clean_email)
    if rec and _verify_pw(password or "", rec.get("password_hash", "")):
        st.session_state.current_user_email = clean_email
        st.session_state.login_fails = 0
        return True, f"Đăng nhập thành công! Xin chào {rec['full_name']}."
    _login_failed()
    return False, "Email hoặc mật khẩu chưa đúng."


def _save_relative_persisted(user: dict, rel_name: str, rel_phone: str, auto_alert: bool) -> tuple[bool, str]:
    phone_clean = normalize_phone(rel_phone)
    rel_name_clean = (rel_name or "").strip() or "Người thân"

    if (rel_phone or "").strip() and not is_valid_vn_phone(rel_phone):
        return False, "Số điện thoại người thân chưa đúng định dạng (ví dụ: 0912345678)."

    user_id = user.get("id")
    if DB_AVAILABLE and db is not None and user_id is not None:
        try:
            return db.update_relative_contact(
                user_id=int(user_id),
                relative_name=rel_name_clean,
                relative_phone=phone_clean,
                auto_alert=bool(auto_alert and phone_clean),
            )
        except Exception as exc:  # noqa: BLE001
            LOG.error("DB cập nhật người thân lỗi: %s", exc)
            return False, "Chưa thể lưu thông tin người thân. Vui lòng thử lại."

    email = user.get("email")
    if email and email in st.session_state.mem_users:
        st.session_state.mem_users[email]["relative_name"] = rel_name_clean
        st.session_state.mem_users[email]["relative_phone"] = phone_clean
        st.session_state.mem_users[email]["auto_alert"] = bool(auto_alert and phone_clean)
    return True, "Đã cập nhật số điện thoại người thân!"


def _save_scan_log(code: str, text: str, diem: int, muc: str, elapsed_ms: float, alert_sent: bool) -> None:
    _, user = _get_active_user()
    user_id = user.get("id") if user else None
    loai_label = TYPE_LABELS_VI.get(code, code)

    if DB_AVAILABLE and db is not None and user_id is not None:
        try:
            db.log_scan_result(
                input_type=loai_label,
                content=mask_sensitive(text),
                risk_score=float(diem),
                risk_level=muc,
                verdict=LEVELS.get(muc, {}).get("headline", muc),
                elapsed_ms=float(elapsed_ms),
                user_id=int(user_id) if user_id is not None else None,
                alert_sent=alert_sent,
            )
            return
        except Exception:  # noqa: BLE001
            pass

    st.session_state.mem_history.insert(0, {
        "Loại": loai_label,
        "Nội dung": mask_sensitive(text)[:50] + ("..." if len(mask_sensitive(text)) > 50 else ""),
        "Điểm rủi ro": f"{diem}/100",
        "Mức cảnh báo": muc,
        "Tốc độ": f"{elapsed_ms:.0f} ms",
    })
    st.session_state.mem_history = st.session_state.mem_history[:6]


def _load_scan_history_rows() -> list[dict]:
    _, user = _get_active_user()
    user_id = user.get("id") if user else None

    if DB_AVAILABLE and db is not None and user_id is not None:
        try:
            rows = db.get_scan_logs(
                user_id=int(user_id) if user_id is not None else None,
                limit=6,
            )
            formatted = []
            for r in rows:
                muc = r.get("risk_level", "")
                content = str(r.get("content", ""))
                score_val = r.get("risk_score", 0)
                try:
                    score_str = f"{int(round(float(score_val)))}/100"
                except (TypeError, ValueError):
                    score_str = f"{score_val}/100"
                formatted.append({
                    "Loại": r.get("input_type", ""),
                    "Nội dung": content[:50] + ("..." if len(content) > 50 else ""),
                    "Điểm rủi ro": score_str,
                    "Mức cảnh báo": muc,
                    "Tốc độ": f"{float(r.get('elapsed_ms', 0.0)):.0f} ms",
                })
            return formatted
        except Exception:  # noqa: BLE001
            pass

    return list(st.session_state.mem_history)[:6]


def _clear_scan_history() -> None:
    _, user = _get_active_user()
    user_id = user.get("id") if user else None
    if DB_AVAILABLE and db is not None and user_id is not None:
        try:
            db.clear_scan_logs(user_id=int(user_id) if user_id is not None else None)
        except Exception:  # noqa: BLE001
            pass
    st.session_state.mem_history = []


def _record_alert_log(recipient_label: str, risk_score_label: str, alert_msg: str) -> None:
    _, user = _get_active_user()
    user_id = user.get("id") if user else None

    if DB_AVAILABLE and db is not None:
        try:
            db.log_alert_event(
                recipient_label=recipient_label,
                risk_score_label=risk_score_label,
                message=alert_msg,
                user_id=int(user_id) if user_id is not None else None,
            )
            return
        except Exception:  # noqa: BLE001
            pass

    if not st.session_state.mem_alerts or st.session_state.mem_alerts[0].get("Nội dung cảnh báo") != alert_msg:
        ts = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
        st.session_state.mem_alerts.insert(0, {
            "Thời gian": ts,
            "Người nhận": recipient_label,
            "Điểm rủi ro": risk_score_label,
            "Nội dung cảnh báo": alert_msg,
        })
        st.session_state.mem_alerts = st.session_state.mem_alerts[:10]


def _load_alert_rows() -> list[dict]:
    _, user = _get_active_user()
    user_id = user.get("id") if user else None
    if DB_AVAILABLE and db is not None and user_id is not None:
        try:
            return db.get_alert_logs(
                user_id=int(user_id) if user_id is not None else None,
                limit=10,
            )
        except Exception:  # noqa: BLE001
            pass
    return list(st.session_state.mem_alerts)[:10]


def _clear_alert_logs() -> None:
    _, user = _get_active_user()
    user_id = user.get("id") if user else None
    if DB_AVAILABLE and db is not None and user_id is not None:
        try:
            db.clear_alert_logs(user_id=int(user_id) if user_id is not None else None)
        except Exception:  # noqa: BLE001
            pass
    st.session_state.mem_alerts = []


def _load_sample() -> None:
    """Điền nội dung + loại dữ liệu theo kịch bản mẫu đang chọn."""
    sample = SAMPLE_CASES[st.session_state.sample_key]
    st.session_state.input_text = sample.get("noi_dung", "")
    st.session_state.input_type = CODE_TO_TYPE.get(sample.get("loai", "tin_nhan"), TYPE_MESSAGE)
    st.session_state.latest_result = None


def sample_label(name: str) -> str:
    """Bỏ emoji trong tên kịch bản và gắn icon Lucide theo loại dữ liệu."""
    kind = CODE_TO_TYPE.get(SAMPLE_CASES[name].get("loai"))
    icon = "pencil-line" if name.startswith(("—", "-")) else TYPE_ICONS.get(kind, "pencil-line")
    text = re.sub("[\U0001F000-\U0001FAFF\u2300-\u23FF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D]", "", name).strip()
    return mdi(icon) + " " + text


# Bản Streamlit mới cho phép đóng ô xổ xuống bằng code, bản cũ thì bấm ra ngoài để đóng
POPOVER_STATE = (
    {"key": "sample_popover", "on_change": "rerun"}
    if "on_change" in inspect.signature(st.popover).parameters else {}
)


def _pick_sample() -> None:
    _load_sample()
    if POPOVER_STATE:
        st.session_state.sample_popover = False


def _reset_form() -> None:
    st.session_state.mic_reset = st.session_state.get("mic_reset", 0) + 1
    st.session_state.input_text = ""
    st.session_state.email_sender = ""
    st.session_state.email_subject = ""
    st.session_state.latest_result = None


_init_storage()
if "latest_result" not in st.session_state:
    st.session_state.latest_result = None
if "sample_key" not in st.session_state:
    st.session_state.sample_key = list(SAMPLE_CASES.keys())[0]
    _load_sample()


def _render_auth_forms(key_prefix: str = "main") -> None:
    """Hiển thị form Đăng nhập / Đăng ký hoặc quản lý SĐT người thân."""
    email, user = _get_active_user()

    if email is None or user is None:
        if st.session_state.view != "register":
            with st.form(f"form_login_{key_prefix}", clear_on_submit=False):
                login_email = st.text_input(
                    "Email", placeholder="demo@safeguard.ai", key=f"login_email_{key_prefix}"
                )
                login_pw = st.text_input(
                    "Mật khẩu", type="password", placeholder="Nhập mật khẩu", key=f"login_pw_{key_prefix}"
                )
                submitted_login = st.form_submit_button("Đăng nhập", type="primary", **STRETCH)
            if submitted_login:
                ok, msg = _login_user_persisted(login_email, login_pw)
                if ok:
                    st.session_state.flash = msg
                    st.session_state.view = "home"
                    st.rerun()
                else:
                    st.error(msg)

        else:
            with st.form(f"form_register_{key_prefix}", clear_on_submit=False):
                reg_name = st.text_input(
                    "Họ và tên", placeholder="Ví dụ: Nguyễn Minh Anh", key=f"reg_name_{key_prefix}"
                )
                reg_email = st.text_input(
                    "Email", placeholder="minhanh@example.com", key=f"reg_email_{key_prefix}"
                )
                reg_pw = st.text_input(
                    "Mật khẩu", type="password", placeholder="Tối thiểu 8 ký tự", key=f"reg_pw_{key_prefix}"
                )
                reg_rel_name = st.text_input(
                    "Tên người thân tin cậy", value="Người thân", key=f"reg_rel_name_{key_prefix}"
                )
                reg_rel_phone = st.text_input(
                    "Số điện thoại người thân nhận cảnh báo",
                    placeholder="Ví dụ: 0912345678",
                    key=f"reg_rel_phone_{key_prefix}",
                )
                submitted_reg = st.form_submit_button("Đăng ký & Lưu SĐT người thân", type="primary", **STRETCH)

            if submitted_reg:
                ok, msg = _register_user_persisted(
                    full_name=reg_name,
                    email=reg_email,
                    password=reg_pw,
                    rel_name=reg_rel_name,
                    rel_phone=reg_rel_phone,
                    auto_alert=True,
                )
                if ok:
                    st.session_state.flash = msg
                    st.session_state.view = "home"
                    st.rerun()
                else:
                    st.error(msg)
    else:
        st.success(f"Đang đăng nhập: **{user['full_name']}** (`{email}`)")
        with st.form(f"form_relative_phone_{key_prefix}"):
            rel_name = st.text_input(
                "Tên người thân", value=user.get("relative_name", "Người thân"), key=f"rel_name_{key_prefix}"
            )
            rel_phone = st.text_input(
                "Số điện thoại người thân nhận cảnh báo",
                value=user.get("relative_phone", ""),
                placeholder="09xxxxxxxx",
                key=f"rel_phone_{key_prefix}",
            )
            auto_alert = st.checkbox(
                "Tự động cảnh báo người thân khi phát hiện mức NGUY HIỂM",
                value=bool(user.get("auto_alert", True)),
                key=f"auto_alert_{key_prefix}",
            )
            saved = st.form_submit_button(mdi("save", "#FFFFFF") + " Lưu số điện thoại người thân", type="primary", **STRETCH)

        if saved:
            ok, msg = _save_relative_persisted(user, rel_name, rel_phone, auto_alert)
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)

        if st.button(mdi("log-out") + " Đăng xuất", key=f"logout_btn_{key_prefix}", **STRETCH):
            st.session_state.current_user_email = None
            st.rerun()


def _go(view: str) -> None:
    st.session_state.view = view


def render_auth_buttons() -> None:
    """Nút tài khoản ở góc phải thanh trên (nút Streamlit nên không mất phiên đăng nhập)."""
    email, user = _get_active_user()
    with st.container(key="topauth"):
        c1, c2 = st.columns(2, gap="small")
        if email and user:
            c1.button(mdi("user") + " Tài khoản", key="nav_account", on_click=_go, args=("account",), **STRETCH)
            if c2.button(mdi("log-out") + " Đăng xuất", key="nav_logout", **STRETCH):
                st.session_state.current_user_email = None
                st.session_state.view = "home"
                st.rerun()
        else:
            c1.button("Đăng nhập", key="nav_login", on_click=_go, args=("login",), **STRETCH)
            c2.button("Đăng ký", key="nav_register", type="primary", on_click=_go, args=("register",), **STRETCH)


def render_auth_page() -> None:
    """Trang riêng cho Đăng nhập / Đăng ký / Tài khoản."""
    logged_in = _get_active_user()[1] is not None
    view = "account" if logged_in else st.session_state.view
    if view == "account" and not logged_in:
        view = "login"
    title, desc = {
        "login": ("Đăng nhập", "Chào mừng bạn quay lại SafeGuard AI."),
        "register": ("Tạo tài khoản", "Lưu người thân tin cậy để nhận cảnh báo khi có rủi ro cao."),
        "account": ("Tài khoản của bạn", "Quản lý người thân nhận cảnh báo."),
    }[view]
    st.markdown(h("""
        <header class="topbar"><div class="topbar-inner">
          <span class="brand"><span class="brand-logo">[[shield-check:#FFFFFF]]</span><span>SafeGuard AI</span></span>
        </div></header>"""), unsafe_allow_html=True)
    with st.container(key="authpage"):
        st.button(mdi("arrow-left") + " Trang chủ", key="nav_home", on_click=_go, args=("home",))
        st.markdown(f'<div class="auth-head"><h1>{title}</h1><p>{desc}</p></div>', unsafe_allow_html=True)
        _render_auth_forms(key_prefix="page")
        if view == "login":
            st.button("Chưa có tài khoản? Đăng ký ngay", key="to_register", type="tertiary",
                      on_click=_go, args=("register",), **STRETCH)
        elif view == "register":
            st.button("Đã có tài khoản? Đăng nhập", key="to_login", type="tertiary",
                      on_click=_go, args=("login",), **STRETCH)


# ───────────────────────── 4. LOGIC PHÂN TÍCH ─────────────────────────
# ── RULES START ──
import unicodedata

_LEVEL_RANK = {"An toàn": 0, "Nghi ngờ": 1, "Nguy hiểm": 2}
_RULE_ADVICE = {
    "Nghi ngờ": "Không bấm link và không gọi lại số trong tin nhắn. Hãy tự mở ứng dụng hoặc gọi hotline chính thức của ngân hàng để kiểm tra.",
    "Nguy hiểm": "Không làm theo hướng dẫn, tuyệt đối không cung cấp OTP hay mật khẩu. Hãy xóa tin nhắn và báo ngay cho ngân hàng hoặc người thân.",
}
_NEG = re.compile(r"(khong|tuyet doi khong|dung|vui long khong)\s+(chia se|cung cap|tiet lo|gui|doc|cho ai)[^.]{0,30}")
_RULES = [
    ("đề nghị nâng hoặc tăng hạn mức thẻ", r"(nang|tang) han muc", 25),
    ("ưu đãi, hoàn tiền, quà tặng hoặc trúng thưởng", r"hoan tien|uu dai|trung thuong|qua tang|nhan thuong|chuc mung", 15),
    ("yêu cầu soạn tin gửi đầu số", r"soan tin|\bgui\s*(\d{3,5}(?![\d.,])|\dx{2,4})\b", 20),
    ("dẫn dụ liên hệ Zalo, Telegram hoặc tư vấn viên", r"zalo|telegram|tu van vien|lien he (ngay|qua)", 10),
    ("yêu cầu cung cấp OTP, mật khẩu hoặc mã xác thực",
     r"(cung cap|gui|cho|nhap|doc|chia se|xac nhan|tiet lo)\s+(lai\s+)?(ma\s+)?(otp|mat khau|xac thuc|pin|cvv)", 35),
    ("đe dọa khóa tài khoản hoặc thúc ép thời hạn",
     r"(khoa|dong bang|tam ngung|ngung) (tai khoan|the)|bi khoa|trong vong \d+\s*(gio|phut)|ngay lap tuc|khan cap", 25),
    ("giả danh cơ quan nhà nước", r"cong an|vien kiem sat|toa an|co quan dieu tra|bao hiem xa hoi|cuc thue", 20),
    ("link rút gọn hoặc tên miền đáng ngờ",
     r"bit\.ly|tinyurl|cutt\.ly|s\.id/|t\.ly/|rebrand\.ly|\.(xyz|top|vip|click|icu|cfd)\b", 25),
    ("yêu cầu chuyển tiền hoặc nộp phí", r"chuyen (khoan|tien)|nop (phi|tien)|phi (xu ly|dat coc|bao hiem|giai ngan)", 25),
    ("khoản tiền lớn bất thường", r"\d{1,3}([.,]\d{3}){2,}\s*(vnd|d\b|dong)", 10),
    ("hứa vay nhanh hoặc giải ngân ngay", r"vay (nhanh|tien)|giai ngan|lai suat 0", 15),
]
_RULES = [(label, re.compile(pat), pts) for label, pat, pts in _RULES]


def _fold(text: str) -> str:
    t = unicodedata.normalize("NFD", str(text or "").lower())
    t = "".join(c for c in t if unicodedata.category(c) != "Mn").replace("đ", "d")
    return re.sub(r"\s+", " ", t)


def apply_scam_rules(text: str, res: dict) -> dict:
    """Kết hợp điểm mô hình với quy tắc nhận diện thủ đoạn lừa đảo tiếng Việt (chỉ nâng mức, không hạ)."""
    out = dict(res or {})
    try:
        model = float(out.get("diem_rui_ro", 0))
    except (TypeError, ValueError):
        model = 0.0
    norm = _NEG.sub(" ", _fold(text))
    hits = [(label, pts) for label, pat, pts in _RULES if pat.search(norm)]

    reasons = out.get("ly_do") or []
    if isinstance(reasons, str):
        reasons = [reasons]
    reasons = [
        re.sub(r"\bSPAM\b", "tin rác/lừa đảo (SPAM)", re.sub(r"\bHAM\b", "tin bình thường (HAM)", str(r)))
        for r in reasons
    ]

    final = model
    if hits:
        rule_score = min(100, sum(pts for _, pts in hits))
        final = max(model, min(100.0, model * 0.5 + rule_score * 0.6))
        if any(label.startswith("yêu cầu cung cấp OTP") for label, _ in hits):
            final = max(final, 70.0)  # đòi OTP/mật khẩu là dấu hiệu lừa đảo nghiêm trọng
        reasons = [f"Phát hiện dấu hiệu thủ đoạn: {label}." for label, _ in hits] + reasons
        computed = "Nguy hiểm" if final >= 70 else "Nghi ngờ" if final >= 40 else "An toàn"
        current = out.get("muc_canh_bao", "Nghi ngờ")
        if _LEVEL_RANK.get(computed, 1) > _LEVEL_RANK.get(current, 1):
            out["muc_canh_bao"] = computed
            out["khuyen_nghi"] = _RULE_ADVICE[computed]
    out["diem_model"] = round(model)
    out["diem_rui_ro"] = round(final)
    out["ly_do"] = reasons
    return out
# ── RULES END ──


def run_analysis(text: str, code: str) -> None:
    with st.spinner("Đang phân tích ngữ cảnh, từ khóa và cấu trúc rủi ro..."):
        try:
            t0 = time.perf_counter()
            res = apply_scam_rules(text, predict(text, code))
            elapsed_ms = (time.perf_counter() - t0) * 1000
        except Exception as exc:  # noqa: BLE001
            st.session_state.latest_result = None
            st.error("Không thể hoàn tất phân tích lúc này. Vui lòng thử lại sau ít phút.")
            LOG.error("Lỗi phân tích: %s", exc)
            return

    try:
        diem = max(0, min(100, int(round(float(res.get("diem_rui_ro", 0))))))
    except (TypeError, ValueError):
        diem = 0
    muc = res.get("muc_canh_bao", "Nghi ngờ")

    email, user = _get_active_user()
    rel_phone = (user or {}).get("relative_phone", "")
    rel_name = (user or {}).get("relative_name", "Người thân")
    has_auto_alert = bool(email and user and user.get("auto_alert") and rel_phone)
    alert_sent = muc == "Nguy hiểm" and has_auto_alert

    if alert_sent:
        ts = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
        alert_msg = f"[Mô phỏng] [SafeGuard AI] Cảnh báo NGUY HIỂM ({diem}/100) cho tài khoản {email} lúc {ts}."
        _record_alert_log(
            recipient_label=f"{rel_name} ({rel_phone})",
            risk_score_label=f"{diem}/100",
            alert_msg=alert_msg,
        )

    _save_scan_log(
        code=code,
        text=text,
        diem=diem,
        muc=muc,
        elapsed_ms=elapsed_ms,
        alert_sent=alert_sent,
    )

    st.session_state.followup_q = None
    st.session_state.latest_result = {
        "data": res,
        "elapsed_ms": elapsed_ms,
        "loai": code,
        "preview": text,
    }


FOLLOWUPS = {
    "Vì sao nội dung này đáng ngờ?": "why",
    "Tôi nên làm gì tiếp theo?": "next",
    "Nếu đã lỡ làm theo thì sao?": "done",
    "Xác minh qua kênh chính thức thế nào?": "verify",
    "Kết quả này đáng tin đến mức nào?": "trust",
}


def render_followup(muc: str, diem: int, reasons: list, advice: str) -> None:
    """Hỏi đáp theo mẫu có sẵn, dựa trên kết quả vừa phân tích (không dùng LLM, không bịa thông tin)."""
    st.markdown(h('<div class="sub-title">[[message-circle]] Hỏi thêm về kết quả này</div>'), unsafe_allow_html=True)
    cols = st.columns(2)
    for i, (label, key) in enumerate(FOLLOWUPS.items()):
        if cols[i % 2].button(label, key=f"fu_{key}", **STRETCH):
            st.session_state.followup_q = key
    q = st.session_state.get("followup_q")
    if not q:
        return

    if q == "why":
        if reasons:
            body = "Hệ thống ghi nhận các dấu hiệu sau:<br>" + "<br>".join(f"• {esc(r)}" for r in reasons)
        else:
            body = "Hệ thống chưa ghi nhận dấu hiệu cụ thể nào. Điểm số đến từ mô hình học máy."
        if muc == "An toàn":
            body += "<br><br>Điểm thấp không có nghĩa là tuyệt đối an toàn. Nếu nội dung yêu cầu tiền, OTP hoặc mật khẩu, hãy vẫn xác minh."
    elif q == "next":
        steps = {
            "Nguy hiểm": "Không bấm link, không gọi lại số trong tin nhắn, không cung cấp OTP hay mật khẩu. Xóa tin nhắn và báo cho người thân.",
            "Nghi ngờ": "Tạm dừng mọi thao tác. Tự mở ứng dụng hoặc website chính thức của ngân hàng để kiểm tra, không dùng link trong tin.",
            "An toàn": "Có thể yên tâm hơn, nhưng vẫn nên đi vào ứng dụng ngân hàng chính thức nếu cần thực hiện giao dịch.",
        }
        body = f"{esc(advice)}<br><br><strong>Tóm tắt:</strong> {steps.get(muc, steps['Nghi ngờ'])}"
    elif q == "done":
        body = ("1. Gọi ngay hotline in ở mặt sau thẻ để khóa thẻ hoặc tài khoản.<br>"
                "2. Đổi mật khẩu ngân hàng và các ứng dụng liên quan, bật xác thực hai lớp.<br>"
                "3. Chụp lại tin nhắn, link, số điện thoại lạ để làm bằng chứng.<br>"
                "4. Trình báo cơ quan công an gần nhất và báo cho người thân.")
    elif q == "verify":
        body = ("• Tự gõ địa chỉ website hoặc mở ứng dụng chính thức của ngân hàng, không bấm link được gửi.<br>"
                "• Gọi hotline in trên thẻ hoặc đăng trên website chính thức của ngân hàng.<br>"
                "• Đến quầy giao dịch nếu vẫn còn nghi ngờ.<br>"
                "• Không gọi lại số điện thoại xuất hiện trong chính tin nhắn đáng ngờ.")
    else:
        body = (f"Điểm {diem}/100 do mô hình học máy ước lượng từ nội dung bạn nhập, nên chỉ có giá trị tham khảo. "
                "Mô hình có thể sai với thủ đoạn mới hoặc nội dung quá ngắn. "
                "Kết quả không thay thế xác nhận từ ngân hàng.")
    st.markdown(f'<div class="advice-card">{body}</div>', unsafe_allow_html=True)


def render_result(latest: dict) -> None:
    res = latest["data"]
    try:
        diem = max(0, min(100, int(round(float(res.get("diem_rui_ro", 0))))))
    except (TypeError, ValueError):
        diem = 0
    muc = res.get("muc_canh_bao", "Nghi ngờ")
    lv = LEVELS.get(muc, LEVELS["Nghi ngờ"])

    reasons = res.get("ly_do") or []
    if isinstance(reasons, str):
        reasons = [reasons]
    advice = res.get("khuyen_nghi", "")

    st.markdown(h(f"""
        <div class="result-top">
          <div class="gauge" role="img" aria-label="Điểm rủi ro {diem} trên 100"
               style="background:conic-gradient({lv['color']} {diem}%, #E2E8F0 0)">
            <div class="gauge-inner"><span class="gauge-num">{diem}</span><span class="gauge-max">/ 100</span></div>
          </div>
          <div class="status-box status-{lv['cls']}">
            <div class="status-label">[[{lv['icon']}:{lv['color']}]] MỨC CẢNH BÁO: {lv['headline']}</div>
            <p class="status-desc">{lv['sub']}</p>
          </div>
        </div>"""), unsafe_allow_html=True)

    st.markdown(h('<div class="sub-title">[[search]] Dấu hiệu & lý do hệ thống phát hiện</div>'), unsafe_allow_html=True)
    if reasons:
        st.markdown("".join(
            f'<div class="reason-item"><strong>#{i}</strong> — {esc(r)}</div>' for i, r in enumerate(reasons, 1)
        ), unsafe_allow_html=True)
    else:
        st.caption("Không có dấu hiệu cụ thể nào được ghi nhận.")

    preview = latest["preview"]
    urls = [preview] if latest["loai"] == "link" else URL_RE.findall(preview)
    if urls:
        st.markdown(h('<div class="sub-title">[[link]] Đường link trong nội dung (đã vô hiệu hóa)</div>'), unsafe_allow_html=True)
        st.markdown("".join(f'<div class="url-item"><code>{esc(defang(u.strip()))}</code></div>' for u in urls[:5]),
                    unsafe_allow_html=True)

    st.markdown(h('<div class="sub-title">[[lightbulb]] Khuyến nghị hành động an toàn</div>'), unsafe_allow_html=True)
    st.markdown(f'<div class="advice-card">{esc(advice)}</div>', unsafe_allow_html=True)

    if muc in ("Nguy hiểm", "Nghi ngờ"):
        st.markdown(h("""
            <div class="help-card"><strong>Nếu bạn đã lỡ bấm link, đọc OTP hoặc chuyển tiền:</strong>
            gọi ngay hotline in ở mặt sau thẻ để khóa thẻ/tài khoản, đổi mật khẩu các ứng dụng liên quan
            và trình báo cơ quan công an gần nhất.</div>"""), unsafe_allow_html=True)

    if muc == "Nguy hiểm":
        email, user = _get_active_user()
        rel_phone = (user or {}).get("relative_phone", "")
        rel_name = (user or {}).get("relative_name", "Người thân")
        if email and user and user.get("auto_alert") and rel_phone:
            st.error(
                mdi("siren", "#DC2626") + f" **Đã ghi nhận cảnh báo (mô phỏng)** cho **{rel_name}** – SĐT **{rel_phone}** "
                f"(mức NGUY HIỂM – {diem}/100). Bản demo chưa gửi SMS thật."
            )
        else:
            st.warning(
                mdi("triangle-alert", "#D97706") + " Nội dung ở mức **NGUY HIỂM**, nhưng bạn chưa đăng nhập hoặc chưa lưu **SĐT người thân** "
                "để nhận cảnh báo tự động. Hãy bấm **Đăng nhập / Đăng ký** ở góc trên bên phải để cấu hình."
            )

    render_followup(muc, diem, reasons, advice)

    kind = TYPE_LABELS_VI.get(latest["loai"], latest["loai"])
    st.markdown(h(f'<div class="meta">[[timer]] Phản hồi: {latest["elapsed_ms"]:.1f} ms · Loại dữ liệu: {kind}</div>'),
                unsafe_allow_html=True)


def render_background() -> None:
    """Nền mạng lưới điểm chuyển động (vẽ bằng canvas phía sau nội dung)."""
    with st.container(key="bgfx"):
        components.html(
            """
            <script>
              const win = window.parent, doc = win.document;
              doc.getElementById("sg-net")?.remove();
              const cv = doc.createElement("canvas");
              cv.id = "sg-net";
              cv.setAttribute("aria-hidden", "true");
              cv.style.cssText = "position:fixed;inset:0;width:100vw;height:100vh;z-index:-1;pointer-events:none";
              doc.querySelector(".stApp").appendChild(cv);
              const ctx = cv.getContext("2d");
              const still = win.matchMedia("(prefers-reduced-motion: reduce)").matches;
              let w, h, pts = [], mouse = null, frame = 0, last = 0;
              function resize() {
                const r = win.devicePixelRatio || 1;
                w = win.innerWidth; h = win.innerHeight;
                cv.width = w * r; cv.height = h * r;
                ctx.setTransform(r, 0, 0, r, 0, 0);
                const n = Math.min(110, Math.round(w * h / 13000));
                pts = Array.from({length: n}, () => ({
                  x: Math.random() * w, y: Math.random() * h,
                  vx: (Math.random() - .5) * .7, vy: (Math.random() - .5) * .7,
                  r: 1.5 + Math.random() * 2
                }));
                if (still) draw(0);
              }
              function line(a, b, max, alpha) {
                const d = Math.hypot(a.x - b.x, a.y - b.y);
                if (d >= max) return;
                ctx.strokeStyle = "rgba(37,99,235," + alpha * (1 - d / max) + ")";
                ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
              }
              function draw(step) {
                ctx.clearRect(0, 0, w, h);
                pts.forEach((p, i) => {
                  p.x += p.vx * step; p.y += p.vy * step;
                  if (p.x < 0 || p.x > w) p.vx *= -1;
                  if (p.y < 0 || p.y > h) p.vy *= -1;
                  for (let j = i + 1; j < pts.length; j++) line(p, pts[j], 130, .35);
                  if (mouse) line(p, mouse, 190, .7);
                  ctx.fillStyle = "rgba(29,78,216,.5)";
                  ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
                });
              }
              function loop(t) {
                draw(Math.min((t - last) / 16.7 || 1, 3));
                last = t;
                frame = win.requestAnimationFrame(loop);
              }
              const move = e => { mouse = {x: e.clientX, y: e.clientY}; };
              win.addEventListener("resize", resize);
              doc.addEventListener("mousemove", move);
              resize();
              if (!still) frame = win.requestAnimationFrame(loop);
              window.addEventListener("pagehide", () => {
                win.cancelAnimationFrame(frame);
                win.removeEventListener("resize", resize);
                doc.removeEventListener("mousemove", move);
                cv.remove();
              });
            </script>
            """,
            height=0,
        )


render_background()

# Giữ nội dung đang nhập khi chuyển qua lại giữa các trang
for _k in ("input_text", "email_sender", "email_subject", "input_type", "sample_key"):
    if _k in st.session_state:
        st.session_state[_k] = st.session_state[_k]

if st.session_state.view != "home":
    render_auth_page()
    st.stop()

if "flash" in st.session_state:
    st.toast(st.session_state.pop("flash"))

# ───────────────────────── 5. THANH ĐIỀU HƯỚNG + HERO ─────────────────────────
st.markdown(h("""
    <div id="top"></div>
    <header class="topbar"><div class="topbar-inner">
      <a class="brand" href="#top" target="_self"><span class="brand-logo">[[shield-check:#FFFFFF]]</span><span>SafeGuard AI</span></a>
      <nav class="nav-links" aria-label="Điều hướng chính">
        <a href="#cong-cu" target="_self">Công cụ</a>
        <a href="#cach-hoat-dong" target="_self">Cách hoạt động</a>
        <a href="#an-toan" target="_self">An toàn dữ liệu</a>
      </nav>
      <div class="topbar-right">
        <details class="nav-mobile"><summary aria-label="Mở menu">[[menu]]</summary>
          <div class="menu">
            <a href="#cong-cu" target="_self">Công cụ</a>
            <a href="#cach-hoat-dong" target="_self">Cách hoạt động</a>
            <a href="#an-toan" target="_self">An toàn dữ liệu</a>
          </div>
        </details>
      </div>
    </div></header>
    <section class="hero">
      <div>
        <div class="hero-badge">[[sparkles]] Đội HEY AI · ĐH Ngân hàng TP.HCM</div>
        <h1 class="brand">SafeGuard AI</h1>
        <p>Trợ lý AI nhận diện tin nhắn SMS, email, ảnh, ghi âm và đường link có dấu hiệu lừa đảo ngân hàng.
           Kiểm tra nhanh, bảo vệ bạn ngay hôm nay.</p>
        <div class="hero-actions"><a class="cta" href="#cong-cu" target="_self">Kiểm tra ngay</a></div>
      </div>
      <div class="hero-art">
        <div class="bubble">Đừng bấm vào link lạ gửi qua SMS hoặc Zalo!</div>
        <svg class="robot" viewBox="0 0 240 250" role="button" tabindex="0" aria-label="Bấm vào robot để xem cảnh báo khác">
        <defs><linearGradient id="rb" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#FFFFFF"/><stop offset="1" stop-color="#DBEAFE"/></linearGradient></defs>
        <circle class="halo" cx="120" cy="130" r="104" fill="none" stroke="#93C5FD" stroke-width="2" stroke-dasharray="6 8"/>
        <line x1="120" y1="40" x2="120" y2="58" stroke="#60A5FA" stroke-width="3"/><circle class="antenna" cx="120" cy="34" r="8" fill="#FBBF24"/>
        <rect x="56" y="86" width="12" height="30" rx="6" fill="#60A5FA"/><rect x="172" y="86" width="12" height="30" rx="6" fill="#60A5FA"/>
        <rect x="62" y="58" width="116" height="84" rx="38" fill="url(#rb)" stroke="#93C5FD" stroke-width="3"/>
        <rect x="76" y="72" width="88" height="56" rx="26" fill="#0B1F3F"/>
        <g class="look"><g class="eyes"><circle cx="104" cy="98" r="11" fill="#38BDF8"/><circle cx="136" cy="98" r="11" fill="#38BDF8"/><circle cx="101" cy="94" r="3.5" fill="#fff"/><circle cx="133" cy="94" r="3.5" fill="#fff"/></g></g>
        <path d="M108 114 Q120 124 132 114" fill="none" stroke="#38BDF8" stroke-width="3" stroke-linecap="round"/>
        <g class="arm"><path d="M90 172 Q62 170 52 142" fill="none" stroke="#93C5FD" stroke-width="12" stroke-linecap="round"/><circle cx="51" cy="138" r="11" fill="#2563EB"/></g>
        <rect x="86" y="148" width="68" height="62" rx="28" fill="url(#rb)" stroke="#93C5FD" stroke-width="3"/>
        <circle cx="120" cy="179" r="13" fill="#0B1F3F"/><circle cx="120" cy="179" r="6" fill="#FBBF24"/>
        <path d="M176 152 L204 162 V184 C204 202 192 214 176 221 C160 214 148 202 148 184 V162 Z" fill="#2563EB" stroke="#FBBF24" stroke-width="3"/>
        <path d="M163 186 l9 9 l17 -19" fill="none" stroke="#fff" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      </div>
    </section>
"""), unsafe_allow_html=True)

def enable_robot_click() -> None:
    """Đổi câu cảnh báo mỗi lần bấm vào robot (chạy trên trình duyệt, không tải lại trang)."""
    components.html(
        """
        <script>
          const quotes = __QUOTES__;
          const doc = window.parent.document;
          function next(e) {
            if (!e.target.closest(".robot")) return;
            if (e.type === "keydown") {
              if (e.key !== "Enter" && e.key !== " ") return;
              e.preventDefault();
            }
            say();
            const robot = doc.querySelector(".hero-art .robot");
            robot.classList.remove("jump");
            void robot.getBoundingClientRect();
            robot.classList.add("jump");
          }
          function say() {
            const bubble = doc.querySelector(".hero-art .bubble");
            if (!bubble) return;
            const i = quotes.indexOf(bubble.textContent.trim());
            bubble.textContent = quotes[(i + 1) % quotes.length];
            bubble.classList.remove("pop");
            void bubble.offsetWidth;
            bubble.classList.add("pop");
          }
          function look(e) {
            const robot = doc.querySelector(".hero-art .robot");
            const eyes = robot && robot.querySelector(".look");
            if (!eyes) return;
            const r = robot.getBoundingClientRect();
            const dx = e.clientX - (r.left + r.width / 2), dy = e.clientY - (r.top + r.height * 0.4);
            const d = Math.hypot(dx, dy) || 1;
            eyes.setAttribute("transform", "translate(" + (6 * dx / d) + " " + (4 * dy / d) + ")");
          }
          setInterval(() => {
            const robot = doc.querySelector(".hero-art .robot");
            if (robot && !robot.matches(":hover")) say();
          }, 6000);
          doc.addEventListener("mousemove", look);
          doc.addEventListener("click", next);
          doc.addEventListener("keydown", next);
          window.addEventListener("pagehide", () => {
            doc.removeEventListener("click", next);
            doc.removeEventListener("keydown", next);
            doc.removeEventListener("mousemove", look);
          });
        </script>
        """.replace("__QUOTES__", json.dumps(ROBOT_QUOTES, ensure_ascii=False)),
        height=0,
    )


render_auth_buttons()
render_ticker()

enable_robot_click()

st.markdown(
    icons_in('<div class="demo-note" role="note">[[info:#92400E]] <strong>Bản demo cuộc thi:</strong> cảnh báo người thân đang được mô phỏng '
    '(chưa gửi SMS thật). Không nhập OTP, mật khẩu hay số tài khoản thật.</div>'),
    unsafe_allow_html=True,
)

st.markdown(h("""
    <div class="grid3">
      <div class="feature"><div class="feature-icon">[[gauge]]</div><h3>Điểm rủi ro trực quan</h3>
        <p>Đồng hồ điểm và mức cảnh báo màu sắc giúp nắm tình hình chỉ trong một cái nhìn.</p></div>
      <div class="feature"><div class="feature-icon">[[mic]]</div><h3>Đa phương thức đầu vào</h3>
        <p>Kiểm tra SMS, URL, Email, ảnh chụp màn hình (OCR), tệp ghi âm cuộc gọi và ghi âm mic trực tiếp.</p></div>
      <div class="feature"><div class="feature-icon">[[compass]]</div><h3>Biết phải làm gì tiếp</h3>
        <p>Khuyến nghị hành động an toàn, đối chiếu với kênh ngân hàng chính thống.</p></div>
    </div>
"""), unsafe_allow_html=True)

render_safety_news()

# ───────────────────────── 6. CÔNG CỤ CHÍNH ─────────────────────────
st.markdown(h("""
    <div class="section-head" id="cong-cu">
      <h2>[[search]] Kiểm tra rủi ro nhanh</h2>
      <p>Chọn loại nội dung, dán nội dung hoặc tải tệp cần kiểm tra, sau đó bấm phân tích.</p>
    </div>
"""), unsafe_allow_html=True)

col_left, col_right = st.columns([1.05, 1.15], gap="large")

with col_left:
    with st.container(border=True):
        st.markdown('<div class="step-label">① Chọn kịch bản mẫu (tùy chọn)</div>', unsafe_allow_html=True)
        # Ô xổ xuống tự làm (popover) để hiển thị được icon trong từng lựa chọn
        with st.container(key="samplebox"):
            with st.popover(sample_label(st.session_state.sample_key), **STRETCH, **POPOVER_STATE):
                st.radio("Kịch bản mẫu", options=list(SAMPLE_CASES.keys()), key="sample_key",
                         format_func=sample_label, on_change=_pick_sample, label_visibility="collapsed")
        mo_ta = SAMPLE_CASES[st.session_state.sample_key].get("mo_ta", "")
        if mo_ta:
            st.caption(mdi("lightbulb") + f" {mo_ta}")

        st.markdown('<div class="step-label">② Chọn loại, ghi âm/tải tệp hoặc nhập nội dung</div>', unsafe_allow_html=True)
        loai_hien_thi = st.radio(
            "Loại dữ liệu đầu vào",
            options=ALL_INPUT_TYPES,
            key="input_type",
            format_func=lambda t: mdi(TYPE_ICONS[t]) + " " + t.split(" ", 1)[1],
            horizontal=True,
            label_visibility="collapsed",
        )
        loai_code = TYPE_TO_CODE[loai_hien_thi]

        if loai_code in ("tin_nhan", "email", "ghi_am"):
            render_live_mic_widget()

        if loai_code == "hinh_anh":
            img_file = st.file_uploader(
                "Tải ảnh chụp màn hình (SMS, Zalo, Email, thông báo lừa đảo)",
                type=["png", "jpg", "jpeg", "webp"],
                key="ocr_image_uploader",
            )
            if img_file is not None and st.button(mdi("scan-text") + " Trích xuất chữ từ ảnh (OCR)", key="run_ocr_btn", **STRETCH):
                ok_ocr, ocr_out = extract_text_from_image(img_file)
                if ok_ocr:
                    st.session_state.input_text = ocr_out
                    st.success("Đã trích xuất nội dung từ ảnh vào ô bên dưới.")
                    st.rerun()
                else:
                    st.warning(ocr_out)

        if loai_code == "ghi_am":
            audio_file = st.file_uploader(
                "Tải bản ghi âm cuộc điện thoại (.wav, .mp3, .m4a, .ogg)",
                type=["wav", "mp3", "m4a", "ogg"],
                key="call_audio_uploader",
            )
            if audio_file is not None:
                file_id = getattr(audio_file, "file_id", None) or hashlib.md5(audio_file.getvalue()).hexdigest()
                if file_id != st.session_state.get("stt_file_id"):
                    with st.spinner("Đang chuyển bản ghi âm thành văn bản..."):
                        ok_stt, stt_out = transcribe_audio_file(audio_file)
                    st.session_state.stt_file_id = file_id
                    st.session_state.stt_error = "" if ok_stt else stt_out
                    st.session_state.latest_result = None
                    if ok_stt:
                        st.session_state.input_text = stt_out[:MAX_CHARS]
                if st.session_state.get("stt_error"):
                    st.warning(st.session_state.stt_error)
                else:
                    st.success("Đã chuyển lời thoại thành văn bản vào ô bên dưới.")

        if loai_code == "email":
            c_sender, c_subj = st.columns(2)
            with c_sender:
                st.text_input("Địa chỉ email người gửi", placeholder="ví dụ: support@bank-verify.xyz", key="email_sender")
            with c_subj:
                st.text_input("Tiêu đề email", placeholder="ví dụ: Khẩn: Xác minh bảo mật tài khoản", key="email_subject")

        placeholder_map = {
            "tin_nhan": "Dán nội dung tin nhắn hoặc dùng Mic phía trên...",
            "link": "Dán đường link cần kiểm tra (ví dụ: http://dangnhap-bank.xyz/verify)",
            "email": "Dán toàn bộ nội dung email (kèm đường link nếu có)...",
            "hinh_anh": "Nội dung chữ trích xuất từ ảnh sẽ hiện ở đây (hoặc dán/sửa trực tiếp)...",
            "ghi_am": "Nội dung cuộc gọi sau khi chuyển sang văn bản sẽ hiện ở đây (hoặc dán/sửa trực tiếp)...",
        }

        noi_dung = st.text_area(
            "Nội dung cần phân tích",
            key="input_text",
            height=155,
            placeholder=placeholder_map.get(loai_code, "Nhập nội dung cần kiểm tra..."),
            max_chars=MAX_CHARS,
            label_visibility="collapsed",
        )
        st.caption(f"Độ dài: {len(noi_dung)}/{MAX_CHARS} ký tự · {mdi('lock')} Không nhập OTP, mật khẩu, CCCD hoặc số tài khoản thật.")

        payload_text = noi_dung.strip()
        if loai_code == "email" and payload_text:
            sender = (st.session_state.get("email_sender") or "").strip()
            subject = (st.session_state.get("email_subject") or "").strip()
            header_parts = []
            if sender:
                header_parts.append(f"Người gửi: {sender}")
            if subject:
                header_parts.append(f"Tiêu đề: {subject}")
            if header_parts:
                payload_text = "\n".join(header_parts) + "\n\n" + payload_text

        b1, b2 = st.columns([2.4, 1])
        with b1:
            check_clicked = st.button(mdi("search", "#FFFFFF") + " Phân tích rủi ro ngay", type="primary", **STRETCH)
        with b2:
            st.button(mdi("trash-2") + " Làm mới", on_click=_reset_form, **STRETCH)

        empty_error = check_clicked and not payload_text
        if empty_error:
            st.error("Vui lòng nhập, ghi âm hoặc tải tệp nội dung trước khi phân tích.")
        elif check_clicked and loai_code == "link" and "." not in payload_text:
            st.warning("Nội dung chưa giống một đường link (thiếu dấu chấm trong tên miền). Kết quả có thể kém chính xác.")
        elif check_clicked and loai_code != "link" and len(payload_text) < 15:
            st.info("Nội dung khá ngắn nên kết quả có thể kém chính xác. Hãy dán đầy đủ nội dung nếu có thể.")

with col_right:
    with st.container(border=True):
        st.markdown('<div class="step-label">③ Báo cáo đánh giá rủi ro từ AI</div>', unsafe_allow_html=True)

        if check_clicked and not empty_error:
            run_analysis(payload_text, loai_code)

        latest = st.session_state.latest_result
        if latest is None:
            st.markdown(h("""
                <div class="empty-state">
                  <div style="font-size:2.2rem">[[shield-check]]</div>
                  <h4>Sẵn sàng kiểm tra dấu hiệu lừa đảo</h4>
                  <p style="margin:0;font-size:.92rem">Chọn kịch bản mẫu, ghi âm/OCR/tải tệp hoặc dán nội dung vào ô bên trái,
                  rồi bấm <strong>Phân tích rủi ro ngay</strong>.</p>
                </div>"""), unsafe_allow_html=True)
        else:
            render_result(latest)

history_rows = _load_scan_history_rows()
if history_rows:
    with st.container(border=True):
        hc1, hc2 = st.columns([4, 1])
        hc1.markdown(h('<div class="step-label">[[clock]] Nhật ký kiểm tra đã lưu</div>'), unsafe_allow_html=True)
        hc2.button(mdi("eraser") + " Xóa lịch sử", on_click=_clear_scan_history, key="clear_history_btn", **STRETCH)
        st.dataframe(history_rows, hide_index=True, **STRETCH)

alert_rows = _load_alert_rows()
if alert_rows:
    with st.container(border=True):
        ac1, ac2 = st.columns([4, 1])
        ac1.markdown(h('<div class="step-label">[[siren]] Nhật ký cảnh báo người thân (mô phỏng, chưa gửi SMS thật)</div>'), unsafe_allow_html=True)
        ac2.button(mdi("eraser") + " Xóa cảnh báo", on_click=_clear_alert_logs, key="clear_alerts_btn", **STRETCH)
        st.dataframe(alert_rows, hide_index=True, **STRETCH)

# ───────────────────────── 7. CÁCH HOẠT ĐỘNG & AN TOÀN ─────────────────────────
st.markdown(h("""
    <div class="section-head" id="cach-hoat-dong">
      <h2>Cách SafeGuard AI hoạt động</h2>
      <p>Quy trình đánh giá nhanh gọn giúp người dùng nhận diện rủi ro trước khi thao tác tài chính.</p>
    </div>
    <div class="grid3">
      <div class="feature"><div class="step-no">1</div><h3>Tiếp nhận & chuyển đổi</h3>
        <p>Nhận SMS, URL, Email, ảnh OCR, tệp ghi âm hoặc mic trực tiếp và chuẩn hóa dữ liệu.</p></div>
      <div class="feature"><div class="step-no">2</div><h3>Chấm điểm & giải thích</h3>
        <p>Chấm điểm rủi ro 0–100 từ mô hình học máy, liệt kê lý do và khuyến nghị cách xử lý.</p></div>
      <div class="feature"><div class="step-no">3</div><h3>Khuyến nghị & cảnh báo</h3>
        <p>Đề xuất bước xử lý an toàn và kích hoạt cảnh báo người thân khi phát hiện rủi ro cao.</p></div>
    </div>
"""), unsafe_allow_html=True)

with st.expander(mdi("library") + " Nguồn dữ liệu / cập nhật cảnh báo & Cơ sở lý thuyết chấm điểm (0–100)", expanded=False):
    st.markdown("#### 1. Nguồn dữ liệu mô hình & cơ chế cập nhật thông tin lừa đảo")
    st.markdown("""
    * **Kiến trúc mô hình đã huấn luyện (`AIC 2026/model.py`):** Sử dụng hai mô hình phân loại lưu dưới dạng artifact (`.pkl`):
      * **Nhánh văn bản/email/OCR/ghi âm:** Vector hóa qua `sms_vectorizer.pkl` và phân loại bằng `sms_model.pkl` (`spam` / `ham`), kết hợp kiểm tra thêm URL nếu có trong email/ảnh.
      * **Nhánh đường link (`link`):** Trích xuất đặc trưng qua `extract_url_features` cùng `url_suspicious_tlds.pkl`, phân loại bằng `url_model.pkl` (`phishing` / `benign`).
    * **Tình trạng cập nhật dữ liệu (MVP):** Hiện dùng bộ artifact tĩnh trong `models/` (kèm kịch bản ở `sample_data.py`), chưa nối feed cảnh báo tự động theo thời gian thực từ bên ngoài; khi có thủ đoạn mới cần huấn luyện lại và cập nhật `.pkl`.
    """)

    st.divider()
    st.markdown("#### 2. Cơ sở lý thuyết đánh giá điểm rủi ro (0–100)")
    st.markdown(md_icons(r"""
    Quy đổi xác suất dự đoán lớp rủi ro (`predict_proba`) thành điểm **0–100**. Điểm mô hình được kết hợp với lớp quy tắc nhận diện thủ đoạn lừa đảo tiếng Việt (có chuẩn hóa không dấu); đây chưa phải xác suất đã hiệu chuẩn:

    * **Với văn bản/email/OCR/ghi âm:** $\text{Điểm rủi ro} = \text{round}\!\left(P(\text{spam} \mid X_{\text{text}}) \times 100\right)$
    * **Với đường link:** $\text{Điểm rủi ro} = \text{round}\!\left(P(\text{phishing} \mid X_{\text{url}}) \times 100\right)$

    **Ngưỡng phân loại (`get_risk_level`):**
    * **[[circle-check:#059669]] An toàn (`< 40`):** Rủi ro thấp.
    * **[[triangle-alert:#D97706]] Nghi ngờ (`40`–`69`):** Cần xác minh qua kênh chính thức.
    * **[[siren:#DC2626]] Nguy hiểm (`>= 70`):** Rủi ro cao, kích hoạt cảnh báo người thân nếu đã bật.

    **Căn cứ chọn ngưỡng:**
    * **Thang chuẩn tham chiếu:** hệ thống chấm điểm mức độ nghiêm trọng CVSS (FIRST.Org, được NVD của Hoa Kỳ áp dụng) chia thang 0–10 thành các dải *Thấp* (dưới 4,0), *Trung bình* (4,0–6,9) và *Cao* (từ 7,0). Nhân với 10, các dải này trùng với ngưỡng 40 và 70 của SafeGuard AI. Đây là cách chia thang theo quy ước, không phải bằng chứng về độ chính xác của mô hình.
    * **Ưu tiên khác nhau ở mỗi ngưỡng:** ngưỡng 40 thấp hơn điểm cắt nhị phân 50 để hạn chế bỏ sót tin lừa đảo; ngưỡng 70 cao hơn để chỉ cảnh báo người thân khi mô hình khá chắc chắn, hạn chế báo nhầm.
    * **Kiểm chứng bằng dữ liệu:** ngưỡng được đối chiếu với precision và recall trên tập kiểm thử của nhóm.
    * **Nguồn:** NIST National Vulnerability Database, *Vulnerability Metrics* (nvd.nist.gov/vuln-metrics/cvss).
    """))

with st.expander(mdi("circle-help") + " Câu hỏi thường gặp", expanded=False):
    st.markdown("""
    **SafeGuard AI có đọc hay lưu thông tin ngân hàng của tôi không?**
    Không nên nhập thông tin nhạy cảm. Nếu bạn đăng nhập, nhật ký chỉ lưu bản đã che email và dãy số dài.

    **Kết quả "An toàn" có nghĩa là chắc chắn không lừa đảo?**
    Không. Đây là đánh giá tham khảo từ mô hình, hãy luôn xác minh qua kênh chính thức khi có yêu cầu tiền hoặc OTP.

    **Cảnh báo người thân hoạt động thế nào?**
    Bản demo chỉ ghi nhận cảnh báo (mô phỏng), chưa gửi SMS thật.

    **Tôi nên dùng loại dữ liệu nào?**
    Dán tin nhắn hoặc link trực tiếp. Với ảnh chụp màn hình, dùng OCR. Với cuộc gọi, tải tệp ghi âm hoặc dùng mic (Chrome/Edge).

    **Hệ thống có cập nhật thủ đoạn mới tự động không?**
    Chưa. Bản MVP dùng mô hình đã huấn luyện sẵn và cần huấn luyện lại khi có thủ đoạn mới.
    """)

st.markdown(h("""
    <div class="section-head" id="an-toan">
      <h2>Nguyên tắc an toàn dữ liệu</h2>
      <p>Lưu ý quan trọng khi kiểm tra nội dung nghi ngờ trên hệ thống.</p>
    </div>
    <div class="grid3">
      <div class="feature"><div class="feature-icon">[[lock-keyhole]]</div><h3>Không chia sẻ thông tin nhạy cảm</h3>
        <p>Tuyệt đối không dán mã OTP, mật khẩu ngân hàng, số thẻ, mã PIN hoặc số CCCD vào ô kiểm tra.</p></div>
      <div class="feature"><div class="feature-icon">[[link]]</div><h3>Không bấm link trực tiếp</h3>
        <p>Các đường link được hiển thị ở dạng đã làm an toàn để tránh truy cập nhầm trang giả mạo.</p></div>
      <div class="feature"><div class="feature-icon">[[landmark]]</div><h3>Xác minh qua kênh chính thức</h3>
        <p>Khi nghi ngờ, hãy liên hệ hotline hoặc ứng dụng chính thức của ngân hàng để đối chiếu.</p></div>
    </div>
"""), unsafe_allow_html=True)

# ───────────────────────── 8. CHÂN TRANG ─────────────────────────
_press_links = "".join(
    f'<li><a href="{esc(i["url"])}" target="_blank" rel="noopener noreferrer">{esc(i["source"])}</a></li>'
    for i in PRESS_NEWS_DATA
)
st.markdown(h(f"""
    <div class="site-footer" role="contentinfo">
      <div class="footer-cta">
        <div><h3>Nhận được tin nhắn đáng ngờ?</h3><p>Kiểm tra trước khi bấm link, đọc OTP hoặc chuyển tiền.</p></div>
        <a href="#cong-cu" target="_self">Kiểm tra ngay</a>
      </div>
      <div class="footer-grid">
        <div class="footer-brand">
          <div class="footer-logo"><span>[[shield-check:#FFFFFF]]</span> SafeGuard AI</div>
          <p>Trợ lý AI nhận diện tin nhắn SMS, email, ảnh, ghi âm và đường link lừa đảo ngân hàng.</p>
          <p>[[mail:#93C5FD]] <a href="mailto:{esc(CONTACT)}">{esc(CONTACT)}</a></p>
          <p>[[user:#93C5FD]] {esc(TEAM)}</p>
        </div>
        <div><h4>Sản phẩm</h4>
          <ul><li><a href="#cong-cu" target="_self">Công cụ kiểm tra</a></li>
              <li><a href="#cach-hoat-dong" target="_self">Cách hoạt động</a></li>
              <li><a href="#an-toan" target="_self">An toàn dữ liệu</a></li></ul></div>
        <div><h4>Tin cảnh báo</h4><ul>{_press_links}</ul></div>
        <div><h4>Báo cáo lừa đảo</h4>
          <ul>
              <li><a href="tel:113">Công an 113</a></li>
              <li>Hotline sau thẻ ngân hàng</li></ul></div>
      </div>
      <div class="copyright">
        <span>© 2026 SafeGuard AI · Cuộc thi AI Automation Innovation Challenge</span>
        <span>Sản phẩm demo, không thay thế tư vấn từ ngân hàng.</span>
      </div>
    </div>
"""), unsafe_allow_html=True)