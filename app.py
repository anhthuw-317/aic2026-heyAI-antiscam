"""
SafeGuard AI – Trợ lý AI nhận diện tin nhắn & đường link lừa đảo ngân hàng
AIC 2026 – HEY AI

Chạy:  streamlit run app.py
Cần cùng thư mục:  predictor.py (predict, USE_REAL_MODEL), sample_data.py (SAMPLE_CASES)
Khuyến nghị: đặt file config.toml vào .streamlit/config.toml để ép theme sáng.
"""
from __future__ import annotations

from datetime import datetime
import html
import re
import time

import streamlit as st
from predictor import USE_REAL_MODEL, predict
from sample_data import SAMPLE_CASES

# ───────────────────────── 1. CẤU HÌNH CHUNG ─────────────────────────
st.set_page_config(
    page_title="SafeGuard AI | Phòng chống lừa đảo ngân hàng – AIC 2026",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

TEAM = "HEY AI – AIC 2026"
CONTACT = "leanhthu31706@gmail.com"  # TODO: thay bằng email thật của nhóm
MAX_CHARS = 2000

TYPE_MESSAGE = "💬 Tin nhắn (SMS / Zalo / Email)"
TYPE_LINK = "🔗 Đường link (URL / Website)"
TYPE_TO_CODE = {TYPE_MESSAGE: "tin_nhan", TYPE_LINK: "link"}
CODE_TO_TYPE = {v: k for k, v in TYPE_TO_CODE.items()}

LEVELS = {
    "Nguy hiểm": dict(cls="danger", icon="🚨", color="#DC2626", headline="NGUY HIỂM",
                      sub="Phát hiện nhiều tín hiệu giả mạo hoặc lừa đảo rủi ro cao. Cần cảnh giác tối đa."),
    "Nghi ngờ": dict(cls="warning", icon="⚠️", color="#D97706", headline="NGHI NGỜ",
                     sub="Nội dung có yếu tố kém minh bạch hoặc bất thường. Nên xác minh qua kênh chính thức."),
    "An toàn": dict(cls="safe", icon="✅", color="#059669", headline="AN TOÀN",
                    sub="Chưa ghi nhận dấu hiệu lừa đảo rõ rệt từ nội dung được kiểm tra."),
}

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)


def _st_version() -> tuple[int, int]:
    parts = re.findall(r"\d+", st.__version__)[:2]
    return int(parts[0]), int(parts[1])


# Streamlit ≥ 1.50 dùng width="stretch"; bản cũ dùng use_container_width
STRETCH = {"width": "stretch"} if _st_version() >= (1, 50) else {"use_container_width": True}


def h(markup: str) -> str:
    """Gộp HTML thành một dòng để Markdown không hiểu nhầm thụt lề là code block."""
    return " ".join(line.strip() for line in markup.strip().splitlines())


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


# ───────────────────────── 2. GIAO DIỆN (CSS) ─────────────────────────
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@600;700;800&family=Inter:wght@400;500;600;700&display=swap');

:root{
  --primary:#0B3A6F; --primary-600:#14509A; --secondary:#0E7490; --accent:#F59E0B;
  --bg:#F5F7FB; --surface:#FFFFFF; --border:#E2E8F0; --text:#0F172A; --muted:#475569;
  --danger:#DC2626; --warning:#D97706; --safe:#059669;
  --radius:16px; --shadow:0 4px 16px rgba(15,23,42,.06);
  color-scheme: light;
}
html, [data-testid="stMain"], section.main{scroll-behavior:smooth}

/* Ẩn thanh mặc định của Streamlit để dùng thanh điều hướng riêng */
#MainMenu, footer, header[data-testid="stHeader"], [data-testid="stToolbar"],
[data-testid="stDecoration"], [data-testid="stHeaderActionElements"]{display:none !important}

.stApp{background:var(--bg); color:var(--text)}
.stApp p,.stApp label,.stApp li,.stApp textarea,.stApp input,.stApp button,
.stApp [data-testid="stMarkdownContainer"]{font-family:'Inter',-apple-system,sans-serif}
.stApp p,.stApp li{line-height:1.6}
.block-container{max-width:1200px; padding:5.5rem 1.25rem 2rem}

/* Thanh điều hướng cố định */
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
.cta{background:var(--accent); color:#0B1F3A !important; font-weight:700; padding:.55rem 1.1rem;
  border-radius:999px; text-decoration:none !important; transition:transform .2s, box-shadow .2s}
.cta:hover{transform:translateY(-1px); box-shadow:0 6px 14px rgba(245,158,11,.35)}
.nav-mobile{display:none; position:relative}
.nav-mobile summary{list-style:none; cursor:pointer; font-size:1.4rem; color:var(--primary); padding:0 .3rem}
.nav-mobile summary::-webkit-details-marker{display:none}
.menu{position:absolute; right:0; top:2.4rem; min-width:190px; background:#fff; border:1px solid var(--border);
  border-radius:12px; box-shadow:var(--shadow); padding:.5rem; display:flex; flex-direction:column}
.menu a{padding:.6rem .75rem; border-radius:8px}

/* Hero */
.hero{background:linear-gradient(125deg,#071937 0%,#0B3A6F 55%,#14509A 100%); border-radius:20px;
  padding:2.2rem 2.2rem 2rem; box-shadow:0 14px 34px rgba(7,25,55,.2); margin-bottom:1.25rem}
.hero-badge{display:inline-block; background:rgba(56,189,248,.16); border:1px solid rgba(125,211,252,.45);
  color:#BAE6FD !important; font-size:.78rem; font-weight:700; letter-spacing:.05em; text-transform:uppercase;
  padding:.3rem .8rem; border-radius:999px; margin-bottom:.8rem}
.hero h1{color:#fff !important; font:800 2.1rem/1.2 'Be Vietnam Pro',sans-serif; margin:0 0 .6rem; padding:0}
.hero p{color:#CBD5E1 !important; font-size:1.05rem; max-width:720px; margin:0 0 1.2rem}
.hero-actions{display:flex; flex-wrap:wrap; gap:.7rem; margin-bottom:1.1rem}
.btn-ghost{border:1px solid rgba(255,255,255,.4); color:#fff !important; padding:.55rem 1.1rem; border-radius:999px;
  text-decoration:none !important; font-weight:600; transition:background .2s}
.btn-ghost:hover{background:rgba(255,255,255,.12)}
.chips{display:flex; flex-wrap:wrap; gap:.5rem}
.chip{background:rgba(255,255,255,.1); color:#E2E8F0 !important; font-size:.85rem; padding:.3rem .75rem; border-radius:999px}

/* Lưới tính năng / các bước */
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

/* Thẻ bao các widget (st.container(border=True)) */
[data-testid="stVerticalBlockBorderWrapper"]{background:var(--surface); border:1px solid var(--border) !important;
  border-radius:var(--radius) !important; box-shadow:var(--shadow); padding:.35rem .4rem}

/* Ô nhập & nút */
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

/* Thanh trạng thái tài khoản / người thân */
.account-banner{background:#FFFFFF; border:1px solid var(--border); border-left:4px solid var(--primary);
  border-radius:14px; padding:.85rem 1.1rem; box-shadow:var(--shadow); margin-bottom:1.1rem;
  display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:.75rem}
.account-title{font-weight:700; color:var(--text); font-size:.98rem}
.account-sub{color:var(--muted) !important; font-size:.9rem; margin:.15rem 0 0}

/* Kết quả */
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

/* Chân trang */
.site-footer{margin-top:2.2rem; background:#071937; color:#CBD5E1; border-radius:20px; padding:1.8rem 2rem}
.footer-grid{display:grid; grid-template-columns:1.6fr 1fr 1.2fr; gap:1.5rem}
.site-footer h4{color:#fff !important; font:700 1rem 'Be Vietnam Pro',sans-serif; margin:0 0 .6rem; padding:0}
.site-footer p,.site-footer a,.site-footer li{color:#CBD5E1 !important; font-size:.92rem; margin:.15rem 0}
.site-footer a{text-decoration:none !important}
.site-footer a:hover{color:#fff !important}
.site-footer ul{list-style:none; padding:0; margin:0}
.copyright{border-top:1px solid rgba(255,255,255,.14); margin-top:1.2rem; padding-top:.9rem; font-size:.82rem}

/* Responsive */
@media (max-width:768px){
  .nav-links{display:none}
  .nav-mobile{display:block}
  .topbar-right{margin-left:auto}
  .hero{padding:1.5rem 1.2rem} .hero h1{font-size:1.55rem}
  .grid3,.footer-grid{grid-template-columns:1fr}
  .block-container{padding-top:5rem}
}
@media (prefers-reduced-motion:reduce){*{transition:none !important; scroll-behavior:auto !important}}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ───────────────────────── 3. TRẠNG THÁI PHIÊN & ĐĂNG NHẬP ─────────────────────────
def _init_auth_state() -> None:
    if "users" not in st.session_state:
        st.session_state.users = {
            "demo@safeguard.ai": {
                "full_name": "Người dùng Demo",
                "password": "123",
                "relative_name": "Người thân",
                "relative_phone": "0901234567",
                "auto_alert": True,
            }
        }
    if "current_user" not in st.session_state:
        st.session_state.current_user = None
    if "auth_modal_open" not in st.session_state:
        st.session_state.auth_modal_open = False
    if "alert_logs" not in st.session_state:
        st.session_state.alert_logs = []


def _get_active_user() -> tuple[str | None, dict | None]:
    _init_auth_state()
    email = st.session_state.current_user
    if not email or email not in st.session_state.users:
        return None, None
    return email, st.session_state.users[email]


def _load_sample() -> None:
    """Điền nội dung + loại dữ liệu theo kịch bản mẫu đang chọn."""
    sample = SAMPLE_CASES[st.session_state.sample_key]
    st.session_state.input_text = sample.get("noi_dung", "")
    st.session_state.input_type = CODE_TO_TYPE.get(sample.get("loai", "tin_nhan"), TYPE_MESSAGE)
    st.session_state.latest_result = None


def _reset_form() -> None:
    st.session_state.input_text = ""
    st.session_state.latest_result = None


def _clear_history() -> None:
    st.session_state.history = []


def _clear_alerts() -> None:
    st.session_state.alert_logs = []


_init_auth_state()
if "history" not in st.session_state:
    st.session_state.history = []
if "latest_result" not in st.session_state:
    st.session_state.latest_result = None
if "sample_key" not in st.session_state:
    st.session_state.sample_key = list(SAMPLE_CASES.keys())[0]
    _load_sample()


def _render_auth_forms(key_prefix: str = "main") -> None:
    """Hiển thị form Đăng nhập / Đăng ký hoặc quản lý SĐT người thân."""
    email, user = _get_active_user()

    if email is None or user is None:
        tab_login, tab_register = st.tabs(
            ["🔑 Đăng nhập", "📝 Đăng ký tài khoản"],
        )

        with tab_login:
            with st.form(f"form_login_{key_prefix}", clear_on_submit=False):
                login_email = st.text_input(
                    "Email", placeholder="demo@safeguard.ai", key=f"login_email_{key_prefix}"
                )
                login_pw = st.text_input(
                    "Mật khẩu", type="password", placeholder="Nhập mật khẩu", key=f"login_pw_{key_prefix}"
                )
                submitted_login = st.form_submit_button("Đăng nhập", type="primary", **STRETCH)
            if submitted_login:
                key = (login_email or "").strip().lower()
                rec = st.session_state.users.get(key)
                if rec and rec["password"] == login_pw:
                    st.session_state.current_user = key
                    st.session_state.auth_modal_open = False
                    st.success(f"Đăng nhập thành công! Xin chào {rec['full_name']}.")
                    st.rerun()
                else:
                    st.error("Email hoặc mật khẩu chưa đúng. (Tài khoản mẫu: demo@safeguard.ai / mật khẩu: 123)")

        with tab_register:
            with st.form(f"form_register_{key_prefix}", clear_on_submit=False):
                reg_name = st.text_input(
                    "Họ và tên", placeholder="Ví dụ: Nguyễn Minh Anh", key=f"reg_name_{key_prefix}"
                )
                reg_email = st.text_input(
                    "Email", placeholder="minhanh@example.com", key=f"reg_email_{key_prefix}"
                )
                reg_pw = st.text_input(
                    "Mật khẩu", type="password", placeholder="Tối thiểu 4 ký tự", key=f"reg_pw_{key_prefix}"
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
                key = (reg_email or "").strip().lower()
                phone_clean = normalize_phone(reg_rel_phone)
                if not key or "@" not in key:
                    st.error("Vui lòng nhập địa chỉ email hợp lệ.")
                elif len(reg_pw or "") < 4:
                    st.error("Mật khẩu cần ít nhất 4 ký tự.")
                elif key in st.session_state.users:
                    st.error("Email này đã được đăng ký.")
                elif reg_rel_phone.strip() and not is_valid_vn_phone(reg_rel_phone):
                    st.error("Số điện thoại người thân chưa đúng định dạng (ví dụ: 0912345678).")
                else:
                    st.session_state.users[key] = {
                        "full_name": (reg_name or "").strip() or "Người dùng mới",
                        "password": reg_pw,
                        "relative_name": (reg_rel_name or "").strip() or "Người thân",
                        "relative_phone": phone_clean,
                        "auto_alert": bool(phone_clean),
                    }
                    st.session_state.current_user = key
                    st.session_state.auth_modal_open = False
                    st.success("Đăng ký tài khoản và lưu số điện thoại người thân thành công!")
                    st.rerun()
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
            saved = st.form_submit_button("💾 Lưu số điện thoại người thân", type="primary", **STRETCH)

        if saved:
            phone_clean = normalize_phone(rel_phone)
            if rel_phone.strip() and not is_valid_vn_phone(rel_phone):
                st.error("Số điện thoại người thân chưa đúng định dạng (ví dụ: 0912345678).")
            else:
                user["relative_name"] = (rel_name or "").strip() or "Người thân"
                user["relative_phone"] = phone_clean
                user["auto_alert"] = auto_alert
                st.success("Đã cập nhật số điện thoại người thân!")
                st.rerun()

        if st.button("🚪 Đăng xuất", key=f"logout_btn_{key_prefix}", **STRETCH):
            st.session_state.current_user = None
            st.rerun()


def _render_account_bar() -> None:
    """Thanh tóm tắt trạng thái tài khoản & SĐT người thân ngay trên trang chính."""
    email, user = _get_active_user()
    if email and user:
        phone_display = user.get("relative_phone") or "Chưa cập nhật"
        rel_name = user.get("relative_name") or "Người thân"
        auto_status = "Bật" if user.get("auto_alert") and user.get("relative_phone") else "Tắt"
        title = f"👤 Tài khoản: {user['full_name']} ({email})"
        sub = f"📞 Người thân ({rel_name}): {phone_display} · Cảnh báo tự động mức Nguy hiểm: {auto_status}"
        btn_label = "⚙️ Quản lý tài khoản & SĐT người thân"
    else:
        title = "👤 Bạn chưa đăng nhập tài khoản"
        sub = "Đăng nhập hoặc đăng ký để lưu SĐT người thân tin cậy và kích hoạt cảnh báo tự động khi gặp rủi ro Nguy hiểm."
        btn_label = "🔐 Đăng nhập / Đăng ký"

    with st.container(border=True):
        c1, c2 = st.columns([3.2, 1.3], vertical_alignment="center")
        with c1:
            st.markdown(f'<div class="account-title">{esc(title)}</div><p class="account-sub">{esc(sub)}</p>',
                        unsafe_allow_html=True)
        with c2:
            if st.button(btn_label, key="toggle_account_panel_btn", **STRETCH):
                st.session_state.auth_modal_open = not st.session_state.auth_modal_open
                st.rerun()

        if st.session_state.auth_modal_open:
            st.divider()
            _render_auth_forms(key_prefix="main")


# Sidebar hỗ trợ mở nhanh đăng nhập / đăng ký & SĐT người thân
with st.sidebar:
    st.markdown("### 🛡️ Tài khoản & Người thân")
    _render_auth_forms(key_prefix="sidebar")


# ───────────────────────── 4. LOGIC PHÂN TÍCH ─────────────────────────
def run_analysis(text: str, code: str) -> None:
    with st.spinner("Đang phân tích ngữ cảnh, từ khóa và cấu trúc rủi ro..."):
        try:
            t0 = time.perf_counter()
            res = predict(text, code)
            elapsed_ms = (time.perf_counter() - t0) * 1000
        except Exception as exc:  # noqa: BLE001 – hiển thị thân thiện cho người dùng
            st.session_state.latest_result = None
            st.error("Không thể hoàn tất phân tích lúc này. Vui lòng thử lại sau ít phút.")
            st.caption(f"Chi tiết kỹ thuật: {exc}")
            return

    st.session_state.latest_result = {"data": res, "elapsed_ms": elapsed_ms, "loai": code, "preview": text}

    diem = res.get("diem_rui_ro", 0)
    muc = res.get("muc_canh_bao", "")
    icon = LEVELS.get(muc, {}).get("icon", "ℹ️")
    st.session_state.history.insert(0, {
        "Loại": "Tin nhắn" if code == "tin_nhan" else "Đường link",
        "Nội dung": text[:50] + ("..." if len(text) > 50 else ""),
        "Điểm rủi ro": f"{diem}/100",
        "Mức cảnh báo": f"{icon} {muc}",
        "Tốc độ": f"{elapsed_ms:.0f} ms",
    })
    st.session_state.history = st.session_state.history[:6]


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

    # Đồng hồ điểm + mức cảnh báo
    st.markdown(h(f"""
        <div class="result-top">
          <div class="gauge" role="img" aria-label="Điểm rủi ro {diem} trên 100"
               style="background:conic-gradient({lv['color']} {diem}%, #E2E8F0 0)">
            <div class="gauge-inner"><span class="gauge-num">{diem}</span><span class="gauge-max">/ 100</span></div>
          </div>
          <div class="status-box status-{lv['cls']}">
            <div class="status-label">{lv['icon']} MỨC CẢNH BÁO: {lv['headline']}</div>
            <p class="status-desc">{lv['sub']}</p>
          </div>
        </div>"""), unsafe_allow_html=True)

    # Dấu hiệu phát hiện
    st.markdown('<div class="sub-title">🔎 Dấu hiệu & lý do hệ thống phát hiện</div>', unsafe_allow_html=True)
    if reasons:
        st.markdown("".join(
            f'<div class="reason-item"><strong>#{i}</strong> — {esc(r)}</div>' for i, r in enumerate(reasons, 1)
        ), unsafe_allow_html=True)
    else:
        st.caption("Không có dấu hiệu cụ thể nào được ghi nhận.")

    # Link xuất hiện trong nội dung (đã vô hiệu hóa để không bấm nhầm)
    preview = latest["preview"]
    urls = [preview] if latest["loai"] == "link" else URL_RE.findall(preview)
    if urls:
        st.markdown('<div class="sub-title">🔗 Đường link trong nội dung (đã vô hiệu hóa)</div>', unsafe_allow_html=True)
        st.markdown("".join(f'<div class="url-item"><code>{esc(defang(u.strip()))}</code></div>' for u in urls[:5]),
                    unsafe_allow_html=True)

    # Khuyến nghị
    st.markdown('<div class="sub-title">💡 Khuyến nghị hành động an toàn</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="advice-card">{esc(advice)}</div>', unsafe_allow_html=True)

    # Trạng thái cảnh báo tự động cho người thân khi ở mức Nguy hiểm
    if muc == "Nguy hiểm":
        email, user = _get_active_user()
        rel_phone = (user or {}).get("relative_phone", "")
        rel_name = (user or {}).get("relative_name", "Người thân")
        if email and user and user.get("auto_alert") and rel_phone:
            ts = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
            alert_msg = f"[SafeGuard AI] Cảnh báo NGUY HIỂM ({diem}/100) cho tài khoản {email} lúc {ts}."
            if not st.session_state.alert_logs or st.session_state.alert_logs[0].get("Nội dung cảnh báo") != alert_msg:
                st.session_state.alert_logs.insert(0, {
                    "Thời gian": ts,
                    "Người nhận": f"{rel_name} ({rel_phone})",
                    "Điểm rủi ro": f"{diem}/100",
                    "Nội dung cảnh báo": alert_msg,
                })
                st.session_state.alert_logs = st.session_state.alert_logs[:10]
            st.error(
                f"🚨 **Đã kích hoạt cảnh báo tự động** tới **{rel_name}** qua SĐT **{rel_phone}** "
                f"(mức cảnh báo: NGUY HIỂM – {diem}/100)."
            )
        else:
            st.warning(
                "⚠️ Nội dung ở mức **NGUY HIỂM**, nhưng bạn chưa đăng nhập hoặc chưa lưu **SĐT người thân** "
                "để nhận cảnh báo tự động. Hãy bấm **Đăng nhập / Đăng ký** ở phía trên để cấu hình."
            )

    kind = "Tin nhắn" if latest["loai"] == "tin_nhan" else "Đường link"
    st.markdown(f'<div class="meta">⏱️ Phản hồi: {latest["elapsed_ms"]:.1f} ms · Loại dữ liệu: {kind}</div>',
                unsafe_allow_html=True)


# ───────────────────────── 5. THANH ĐIỀU HƯỚNG + HERO ─────────────────────────
st.markdown(h("""
    <div id="top"></div>
    <header class="topbar"><div class="topbar-inner">
      <a class="brand" href="#top" target="_self"><span class="brand-logo">🛡️</span><span>SafeGuard AI</span></a>
      <nav class="nav-links" aria-label="Điều hướng chính">
        <a href="#cong-cu" target="_self">Công cụ</a>
        <a href="#cach-hoat-dong" target="_self">Cách hoạt động</a>
        <a href="#an-toan" target="_self">An toàn dữ liệu</a>
      </nav>
      <div class="topbar-right">
        <a class="cta" href="#cong-cu" target="_self">Kiểm tra ngay</a>
        <details class="nav-mobile"><summary aria-label="Mở menu">☰</summary>
          <div class="menu">
            <a href="#cong-cu" target="_self">Công cụ</a>
            <a href="#cach-hoat-dong" target="_self">Cách hoạt động</a>
            <a href="#an-toan" target="_self">An toàn dữ liệu</a>
          </div>
        </details>
      </div>
    </div></header>
    <section class="hero">
      <div class="hero-badge">AIC 2026 • HEY AI</div>
      <h1>Trợ lý AI nhận diện tin nhắn & đường link lừa đảo</h1>
      <p>Chấm điểm rủi ro 0–100, chỉ ra dấu hiệu bất thường và đưa ra khuyến nghị hành động rõ ràng
         cho khách hàng ngân hàng.</p>
      <div class="hero-actions">
        <a class="cta" href="#cong-cu" target="_self">🔍 Bắt đầu kiểm tra</a>
        <a class="btn-ghost" href="#cach-hoat-dong" target="_self">Xem cách hoạt động</a>
      </div>
      <div class="chips"><span class="chip">Thang điểm 0–100</span><span class="chip">Giải thích từng dấu hiệu</span>
        <span class="chip">Khuyến nghị hành động</span></div>
    </section>
"""), unsafe_allow_html=True)

_render_account_bar()

st.markdown(h("""
    <div class="grid3">
      <div class="feature"><div class="feature-icon">📊</div><h3>Điểm rủi ro trực quan</h3>
        <p>Đồng hồ điểm và mức cảnh báo màu sắc giúp nắm tình hình chỉ trong một cái nhìn.</p></div>
      <div class="feature"><div class="feature-icon">🔎</div><h3>Giải thích rõ ràng</h3>
        <p>Liệt kê từng dấu hiệu khiến nội dung bị nghi ngờ, không chỉ đưa ra kết luận.</p></div>
      <div class="feature"><div class="feature-icon">🧭</div><h3>Biết phải làm gì tiếp</h3>
        <p>Khuyến nghị hành động an toàn, đối chiếu với kênh ngân hàng chính thống.</p></div>
    </div>
"""), unsafe_allow_html=True)

# ───────────────────────── 6. CÔNG CỤ CHÍNH ─────────────────────────
st.markdown(h("""
    <div class="section-head" id="cong-cu">
      <h2>Kiểm tra nội dung đáng ngờ</h2>
      <p>Chọn kịch bản mẫu hoặc dán nội dung của bạn, sau đó bấm phân tích.</p>
    </div>
"""), unsafe_allow_html=True)

col_left, col_right = st.columns([1.05, 1.15], gap="large")

with col_left:
    with st.container(border=True):
        st.markdown('<div class="step-label">① Chọn kịch bản mẫu (tùy chọn)</div>', unsafe_allow_html=True)
        st.selectbox("Kịch bản mẫu", options=list(SAMPLE_CASES.keys()), key="sample_key",
                     on_change=_load_sample, label_visibility="collapsed")
        mo_ta = SAMPLE_CASES[st.session_state.sample_key].get("mo_ta", "")
        if mo_ta:
            st.caption(f"💡 {mo_ta}")

        st.markdown('<div class="step-label">② Chọn loại và nhập nội dung</div>', unsafe_allow_html=True)
        loai_hien_thi = st.radio("Loại dữ liệu đầu vào", options=[TYPE_MESSAGE, TYPE_LINK],
                                 key="input_type", horizontal=True, label_visibility="collapsed")
        loai_code = TYPE_TO_CODE[loai_hien_thi]

        placeholder = ("Dán nội dung tin nhắn cần kiểm tra (ví dụ: thông báo khóa tài khoản, ưu đãi, OTP...)"
                       if loai_code == "tin_nhan"
                       else "Dán đường link cần kiểm tra (ví dụ: http://dangnhap-bank.xyz/verify)")
        noi_dung = st.text_area("Nội dung cần phân tích", key="input_text", height=170,
                                placeholder=placeholder, max_chars=MAX_CHARS, label_visibility="collapsed")
        st.caption(f"Độ dài: {len(noi_dung)}/{MAX_CHARS} ký tự · 🔒 Không nhập OTP, mật khẩu, CCCD hoặc số tài khoản thật.")

        b1, b2 = st.columns([2.4, 1])
        with b1:
            check_clicked = st.button("🔍 Phân tích rủi ro ngay", type="primary", **STRETCH)
        with b2:
            st.button("🗑️ Làm mới", on_click=_reset_form, **STRETCH)

        empty_error = check_clicked and not noi_dung.strip()
        if empty_error:
            st.error("Vui lòng nhập nội dung tin nhắn hoặc đường link trước khi phân tích.")

with col_right:
    with st.container(border=True):
        st.markdown('<div class="step-label">③ Báo cáo đánh giá rủi ro từ AI</div>', unsafe_allow_html=True)

        if check_clicked and not empty_error:
            run_analysis(noi_dung.strip(), loai_code)

        latest = st.session_state.latest_result
        if latest is None:
            st.markdown(h("""
                <div class="empty-state">
                  <div style="font-size:2.2rem">🛡️</div>
                  <h4>Sẵn sàng kiểm tra dấu hiệu lừa đảo</h4>
                  <p style="margin:0;font-size:.92rem">Chọn một kịch bản mẫu hoặc dán nội dung vào ô bên trái,
                  rồi bấm <strong>Phân tích rủi ro ngay</strong>.</p>
                </div>"""), unsafe_allow_html=True)
        else:
            render_result(latest)

# Nhật ký phiên
if st.session_state.history:
    with st.container(border=True):
        hc1, hc2 = st.columns([4, 1])
        hc1.markdown('<div class="step-label">🕒 Nhật ký kiểm tra trong phiên làm việc</div>', unsafe_allow_html=True)
        hc2.button("🧹 Xóa lịch sử", on_click=_clear_history, key="clear_history_btn", **STRETCH)
        st.dataframe(st.session_state.history, hide_index=True, **STRETCH)

if st.session_state.alert_logs:
    with st.container(border=True):
        ac1, ac2 = st.columns([4, 1])
        ac1.markdown('<div class="step-label">🚨 Nhật ký cảnh báo tự động tới người thân</div>', unsafe_allow_html=True)
        ac2.button("🧹 Xóa cảnh báo", on_click=_clear_alerts, key="clear_alerts_btn", **STRETCH)
        st.dataframe(st.session_state.alert_logs, hide_index=True, **STRETCH)

# ───────────────────────── 7. CÁCH HOẠT ĐỘNG & AN TOÀN ─────────────────────────
st.markdown(h("""
    <div class="section-head" id="cach-hoat-dong">
      <h2>Cách SafeGuard AI hoạt động</h2>
      <p>Quy trình đánh giá nhanh gọn giúp người dùng nhận diện rủi ro trước khi thao tác tài chính.</p>
    </div>
    <div class="grid3">
      <div class="feature"><div class="step-no">1</div><h3>Tiếp nhận & làm sạch</h3>
        <p>Nhận tin nhắn hoặc đường link, chuẩn hóa văn bản và vô hiệu hóa liên kết khi hiển thị.</p></div>
      <div class="feature"><div class="step-no">2</div><h3>Chấm điểm & giải thích</h3>
        <p>Tổng hợp tín hiệu bất thường thành thang điểm 0–100 kèm các lý do cụ thể dễ hiểu.</p></div>
      <div class="feature"><div class="step-no">3</div><h3>Khuyến nghị & cảnh báo</h3>
        <p>Đề xuất bước xử lý an toàn và kích hoạt cảnh báo người thân khi phát hiện rủi ro cao.</p></div>
    </div>

    <div class="section-head" id="an-toan">
      <h2>Nguyên tắc an toàn dữ liệu</h2>
      <p>Lưu ý quan trọng khi kiểm tra nội dung nghi ngờ trên hệ thống.</p>
    </div>
    <div class="grid3">
      <div class="feature"><div class="feature-icon">🔐</div><h3>Không chia sẻ thông tin nhạy cảm</h3>
        <p>Tuyệt đối không dán mã OTP, mật khẩu ngân hàng, số thẻ, mã PIN hoặc số CCCD vào ô kiểm tra.</p></div>
      <div class="feature"><div class="feature-icon">🔗</div><h3>Không bấm link trực tiếp</h3>
        <p>Các đường link được hiển thị ở dạng đã làm an toàn để tránh truy cập nhầm trang giả mạo.</p></div>
      <div class="feature"><div class="feature-icon">🏦</div><h3>Xác minh qua kênh chính thức</h3>
        <p>Khi nghi ngờ, hãy liên hệ hotline hoặc ứng dụng chính thức của ngân hàng để đối chiếu.</p></div>
    </div>

    <footer class="site-footer">
      <div class="footer-grid">
        <div>
          <h4>🛡️ SafeGuard AI</h4>
          <p>Giải pháp hỗ trợ nhận diện tin nhắn và đường link lừa đảo ngân hàng cho người dùng phổ thông.</p>
          <p>Đội thi: <strong>""" + esc(TEAM) + """</strong></p>
        </div>
        <div>
          <h4>Điều hướng nhanh</h4>
          <ul>
            <li><a href="#top" target="_self">Đầu trang</a></li>
            <li><a href="#cong-cu" target="_self">Công cụ kiểm tra</a></li>
            <li><a href="#cach-hoat-dong" target="_self">Cách hoạt động</a></li>
            <li><a href="#an-toan" target="_self">An toàn dữ liệu</a></li>
          </ul>
        </div>
        <div>
          <h4>Liên hệ hỗ trợ</h4>
          <p>Email: <a href="mailto:""" + esc(CONTACT) + """">""" + esc(CONTACT) + """</a></p>
          <p>Chế độ mô hình: """ + ("Mô hình thực" if USE_REAL_MODEL else "Phân tích quy tắc / MVP") + """</p>
        </div>
      </div>
      <div class="copyright">© 2026 SafeGuard AI · """ + esc(TEAM) + """. Sản phẩm phục vụ mục đích đánh giá và hỗ trợ phòng ngừa rủi ro.</div>
    </footer>
"""), unsafe_allow_html=True)