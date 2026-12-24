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
import json
import logging
import os
import re
import secrets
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
st.set_page_config(
    page_title="SafeGuard AI | Phòng chống lừa đảo ngân hàng – AIC 2026",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

TEAM = "HEY AI – AIC 2026"
CONTACT = "heyai@gmail.com"
MAX_CHARS = 2000

TYPE_MESSAGE = "💬 Tin nhắn (SMS / Zalo)"
TYPE_LINK = "🔗 Đường link (URL)"
TYPE_EMAIL = "✉️ Email"
TYPE_IMAGE = "🖼️ Hình ảnh (OCR)"
TYPE_AUDIO = "🎙️ Bản ghi âm cuộc gọi"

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
    "Nguy hiểm": dict(cls="danger", icon="🚨", color="#DC2626", headline="NGUY HIỂM",
                      sub="Phát hiện nhiều tín hiệu giả mạo hoặc lừa đảo rủi ro cao. Cần cảnh giác tối đa."),
    "Nghi ngờ": dict(cls="warning", icon="⚠️", color="#D97706", headline="NGHI NGỜ",
                     sub="Nội dung có yếu tố kém minh bạch hoặc bất thường. Nên xác minh qua kênh chính thức."),
    "An toàn": dict(cls="safe", icon="✅", color="#059669", headline="AN TOÀN",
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
        "url": "https://vnexpress.net/chu-de/lua-dao-truc-tuyen-2589",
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


def render_live_mic_widget() -> None:
    """Ghi âm giọng nói trực tiếp bằng Web Speech API trên trình duyệt (tiếng Việt)."""
    components.html(
        """
        <div style="font-family: Inter, sans-serif; background:#F8FAFC; border:1px solid #CBD5E1; border-radius:12px; padding:10px 12px;">
          <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
            <button id="micStartBtn" type="button" onclick="startDictation()"
              style="background:#1D4ED8; color:#fff; border:none; border-radius:8px; padding:7px 12px; font-weight:600; cursor:pointer;">
              🎤 Bắt đầu nói (Mic)
            </button>
            <button id="micStopBtn" type="button" onclick="stopDictation()" disabled
              style="background:#E2E8F0; color:#0F172A; border:none; border-radius:8px; padding:7px 12px; font-weight:600; cursor:pointer;">
              ⏹ Dừng
            </button>
            <button id="micCopyBtn" type="button" onclick="copyTranscript()"
              style="background:#FFFFFF; color:#1D4ED8; border:1px solid #1D4ED8; border-radius:8px; padding:7px 12px; font-weight:600; cursor:pointer;">
              📋 Copy nội dung
            </button>
            <span id="micStatus" style="font-size:12px; color:#475569;">Hỗ trợ Chrome/Edge (vi-VN)</span>
          </div>
          <textarea id="micTranscript" rows="2" placeholder="Lời nói từ mic sẽ hiện tại đây, bấm Copy rồi dán (Ctrl+V) vào ô bên dưới..."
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
              statusEl.innerText = "Lỗi mic: " + e.error;
              document.getElementById("micStartBtn").disabled = false;
              document.getElementById("micStopBtn").disabled = true;
            };

            recog.onend = () => {
              document.getElementById("micStartBtn").disabled = false;
              document.getElementById("micStopBtn").disabled = true;
              statusEl.innerText = "Đã dừng ghi âm.";
            };

            recog.start();
            statusEl.innerText = "Đang nghe tiếng Việt...";
            document.getElementById("micStartBtn").disabled = true;
            document.getElementById("micStopBtn").disabled = false;
          }

          function stopDictation() {
            if (recog) recog.stop();
          }

          function copyTranscript() {
            const area = document.getElementById("micTranscript");
            const done = () => { document.getElementById("micStatus").innerText = "Đã copy. Dán (Ctrl+V) vào ô nội dung bên dưới."; };
            if (navigator.clipboard && window.isSecureContext) {
              navigator.clipboard.writeText(area.value).then(done).catch(() => { area.select(); done(); });
            } else { area.select(); done(); }
          }
        </script>
        """,
        height=125,
    )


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
.news-card{border:1px solid var(--border-subtle);background:#F8FBFF;border-radius:14px;padding:.8rem;margin-bottom:.6rem}
.news-card.danger{border-left:4px solid var(--danger)}
.news-card.warning{border-left:4px solid var(--accent-orange)}
.news-card strong{display:block;color:var(--ink-primary);font-size:.9rem;margin-bottom:.25rem}
.news-card p{color:var(--ink-secondary)!important;font-size:.82rem;margin:.15rem 0}
.news-card a{color:#1D4ED8!important;text-decoration:none!important}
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
.robot{cursor:pointer}
.robot:focus-visible{outline:3px solid var(--accent); border-radius:16px}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


def render_safety_news() -> None:
    """Bảng tin cảnh báo hiển thị ở cột trái."""
    with st.sidebar:
        st.markdown('<div class="side-title"><span class="side-dot"></span>BẢNG TIN CẢNH BÁO</div>', unsafe_allow_html=True)
        news_tab, press_tab = st.tabs(["Chiêu trò", "Báo chí"])

        with news_tab:
            for item in SCAM_NEWS_DATA:
                st.markdown(h(f"""
                    <div class="news-card {esc(item['type'])}">
                      <strong>{esc(item['title'])}</strong>
                      <p>{esc(item['summary'])}</p>
                      <p><b>Khuyến nghị:</b> {esc(item['advice'])}</p>
                    </div>
                """), unsafe_allow_html=True)

        with press_tab:
            st.caption("Liên kết mở chuyên mục của từng báo để bạn đọc các tin mới nhất.")
            for item in PRESS_NEWS_DATA:
                st.markdown(h(f"""
                    <div class="news-card">
                      <strong>{esc(item['source'])}</strong>
                      <p><a href="{esc(item['url'])}" target="_blank" rel="noopener noreferrer">{esc(item['title'])}</a></p>
                    </div>
                """), unsafe_allow_html=True)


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
    if "auth_modal_open" not in st.session_state:
        st.session_state.auth_modal_open = False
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

    icon = LEVELS.get(muc, {}).get("icon", "ℹ️")
    st.session_state.mem_history.insert(0, {
        "Loại": loai_label,
        "Nội dung": mask_sensitive(text)[:50] + ("..." if len(mask_sensitive(text)) > 50 else ""),
        "Điểm rủi ro": f"{diem}/100",
        "Mức cảnh báo": f"{icon} {muc}",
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
                icon = LEVELS.get(muc, {}).get("icon", "ℹ️")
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
                    "Mức cảnh báo": f"{icon} {muc}",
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


def _reset_form() -> None:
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
        tab_login, tab_register = st.tabs(["🔑 Đăng nhập", "📝 Đăng ký tài khoản"])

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
                ok, msg = _login_user_persisted(login_email, login_pw)
                if ok:
                    st.session_state.auth_modal_open = False
                    st.success(msg)
                    st.rerun()
                else:
                    st.error(msg)

        with tab_register:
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
                    st.session_state.auth_modal_open = False
                    st.success(msg)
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
            saved = st.form_submit_button("💾 Lưu số điện thoại người thân", type="primary", **STRETCH)

        if saved:
            ok, msg = _save_relative_persisted(user, rel_name, rel_phone, auto_alert)
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)

        if st.button("🚪 Đăng xuất", key=f"logout_btn_{key_prefix}", **STRETCH):
            st.session_state.current_user_email = None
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
    st.markdown('<div class="sub-title">💬 Hỏi thêm về kết quả này</div>', unsafe_allow_html=True)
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
            <div class="status-label">{lv['icon']} MỨC CẢNH BÁO: {lv['headline']}</div>
            <p class="status-desc">{lv['sub']}</p>
          </div>
        </div>"""), unsafe_allow_html=True)

    st.markdown('<div class="sub-title">🔎 Dấu hiệu & lý do hệ thống phát hiện</div>', unsafe_allow_html=True)
    if reasons:
        st.markdown("".join(
            f'<div class="reason-item"><strong>#{i}</strong> — {esc(r)}</div>' for i, r in enumerate(reasons, 1)
        ), unsafe_allow_html=True)
    else:
        st.caption("Không có dấu hiệu cụ thể nào được ghi nhận.")

    preview = latest["preview"]
    urls = [preview] if latest["loai"] == "link" else URL_RE.findall(preview)
    if urls:
        st.markdown('<div class="sub-title">🔗 Đường link trong nội dung (đã vô hiệu hóa)</div>', unsafe_allow_html=True)
        st.markdown("".join(f'<div class="url-item"><code>{esc(defang(u.strip()))}</code></div>' for u in urls[:5]),
                    unsafe_allow_html=True)

    st.markdown('<div class="sub-title">💡 Khuyến nghị hành động an toàn</div>', unsafe_allow_html=True)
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
                f"🚨 **Đã ghi nhận cảnh báo (mô phỏng)** cho **{rel_name}** – SĐT **{rel_phone}** "
                f"(mức NGUY HIỂM – {diem}/100). Bản demo chưa gửi SMS thật."
            )
        else:
            st.warning(
                "⚠️ Nội dung ở mức **NGUY HIỂM**, nhưng bạn chưa đăng nhập hoặc chưa lưu **SĐT người thân** "
                "để nhận cảnh báo tự động. Hãy bấm **Đăng nhập / Đăng ký** ở phía trên để cấu hình."
            )

    render_followup(muc, diem, reasons, advice)

    kind = TYPE_LABELS_VI.get(latest["loai"], latest["loai"])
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
      <div>
        <div class="hero-badge">✨ Đội HEY AI · ĐH Ngân hàng TP.HCM</div>
        <h1 class="brand">SafeGuard AI</h1>
        <p>Trợ lý AI nhận diện tin nhắn SMS, email, ảnh, ghi âm và đường link có dấu hiệu lừa đảo ngân hàng.
           Kiểm tra nhanh, bảo vệ bạn ngay hôm nay.</p>
        <div class="hero-actions"><a class="cta" href="#cong-cu" target="_self">Kiểm tra ngay</a></div>
      </div>
      <div class="hero-art">
        <div class="bubble" aria-live="polite">Đừng bấm vào link lạ gửi qua SMS hoặc Zalo!</div>
        <svg class="robot" viewBox="0 0 240 250" role="button" tabindex="0" aria-label="Bấm vào robot để xem cảnh báo khác">
        <defs><linearGradient id="rb" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#FFFFFF"/><stop offset="1" stop-color="#DBEAFE"/></linearGradient></defs>
        <circle class="halo" cx="120" cy="130" r="104" fill="none" stroke="#93C5FD" stroke-width="2" stroke-dasharray="6 8"/>
        <line x1="120" y1="40" x2="120" y2="58" stroke="#60A5FA" stroke-width="3"/><circle cx="120" cy="34" r="8" fill="#FBBF24"/>
        <rect x="56" y="86" width="12" height="30" rx="6" fill="#60A5FA"/><rect x="172" y="86" width="12" height="30" rx="6" fill="#60A5FA"/>
        <rect x="62" y="58" width="116" height="84" rx="38" fill="url(#rb)" stroke="#93C5FD" stroke-width="3"/>
        <rect x="76" y="72" width="88" height="56" rx="26" fill="#0B1F3F"/>
        <g class="eyes"><circle cx="104" cy="98" r="11" fill="#38BDF8"/><circle cx="136" cy="98" r="11" fill="#38BDF8"/><circle cx="101" cy="94" r="3.5" fill="#fff"/><circle cx="133" cy="94" r="3.5" fill="#fff"/></g>
        <path d="M108 114 Q120 124 132 114" fill="none" stroke="#38BDF8" stroke-width="3" stroke-linecap="round"/>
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
            const bubble = doc.querySelector(".hero-art .bubble");
            const i = quotes.indexOf(bubble.textContent.trim());
            bubble.textContent = quotes[(i + 1) % quotes.length];
          }
          doc.addEventListener("click", next);
          doc.addEventListener("keydown", next);
          window.addEventListener("pagehide", () => {
            doc.removeEventListener("click", next);
            doc.removeEventListener("keydown", next);
          });
        </script>
        """.replace("__QUOTES__", json.dumps(ROBOT_QUOTES, ensure_ascii=False)),
        height=0,
    )


_render_account_bar()

enable_robot_click()

st.markdown(
    '<div class="demo-note" role="note">ℹ️ <strong>Bản demo cuộc thi:</strong> cảnh báo người thân đang được mô phỏng '
    '(chưa gửi SMS thật). Không nhập OTP, mật khẩu hay số tài khoản thật.</div>',
    unsafe_allow_html=True,
)

st.markdown(h("""
    <div class="grid3">
      <div class="feature"><div class="feature-icon">📊</div><h3>Điểm rủi ro trực quan</h3>
        <p>Đồng hồ điểm và mức cảnh báo màu sắc giúp nắm tình hình chỉ trong một cái nhìn.</p></div>
      <div class="feature"><div class="feature-icon">🎙️</div><h3>Đa phương thức đầu vào</h3>
        <p>Kiểm tra SMS, URL, Email, ảnh chụp màn hình (OCR), tệp ghi âm cuộc gọi và ghi âm mic trực tiếp.</p></div>
      <div class="feature"><div class="feature-icon">🧭</div><h3>Biết phải làm gì tiếp</h3>
        <p>Khuyến nghị hành động an toàn, đối chiếu với kênh ngân hàng chính thống.</p></div>
    </div>
"""), unsafe_allow_html=True)

render_safety_news()

# ───────────────────────── 6. CÔNG CỤ CHÍNH ─────────────────────────
st.markdown(h("""
    <div class="section-head" id="cong-cu">
      <h2>🔍 Kiểm tra rủi ro nhanh</h2>
      <p>Chọn loại nội dung, dán nội dung hoặc tải tệp cần kiểm tra, sau đó bấm phân tích.</p>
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

        st.markdown('<div class="step-label">② Chọn loại, ghi âm/tải tệp hoặc nhập nội dung</div>', unsafe_allow_html=True)
        loai_hien_thi = st.radio(
            "Loại dữ liệu đầu vào",
            options=ALL_INPUT_TYPES,
            key="input_type",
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
            if img_file is not None and st.button("🔎 Trích xuất chữ từ ảnh (OCR)", key="run_ocr_btn", **STRETCH):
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
            if audio_file is not None and st.button("🎧 Chuyển bản ghi âm thành văn bản", key="run_stt_btn", **STRETCH):
                ok_stt, stt_out = transcribe_audio_file(audio_file)
                if ok_stt:
                    st.session_state.input_text = stt_out
                    st.success("Đã chuyển lời thoại thành văn bản vào ô bên dưới.")
                    st.rerun()
                else:
                    st.warning(stt_out)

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
        st.caption(f"Độ dài: {len(noi_dung)}/{MAX_CHARS} ký tự · 🔒 Không nhập OTP, mật khẩu, CCCD hoặc số tài khoản thật.")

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
            check_clicked = st.button("🔍 Phân tích rủi ro ngay", type="primary", **STRETCH)
        with b2:
            st.button("🗑️ Làm mới", on_click=_reset_form, **STRETCH)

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
                  <div style="font-size:2.2rem">🛡️</div>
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
        hc1.markdown('<div class="step-label">🕒 Nhật ký kiểm tra đã lưu</div>', unsafe_allow_html=True)
        hc2.button("🧹 Xóa lịch sử", on_click=_clear_scan_history, key="clear_history_btn", **STRETCH)
        st.dataframe(history_rows, hide_index=True, **STRETCH)

alert_rows = _load_alert_rows()
if alert_rows:
    with st.container(border=True):
        ac1, ac2 = st.columns([4, 1])
        ac1.markdown('<div class="step-label">🚨 Nhật ký cảnh báo người thân (mô phỏng, chưa gửi SMS thật)</div>', unsafe_allow_html=True)
        ac2.button("🧹 Xóa cảnh báo", on_click=_clear_alert_logs, key="clear_alerts_btn", **STRETCH)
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

with st.expander("📚 Nguồn dữ liệu / cập nhật cảnh báo & Cơ sở lý thuyết chấm điểm (0–100)", expanded=False):
    st.markdown("#### 1. Nguồn dữ liệu mô hình & cơ chế cập nhật thông tin lừa đảo")
    st.markdown("""
    * **Kiến trúc mô hình đã huấn luyện (`AIC 2026/model.py`):** Sử dụng hai mô hình phân loại lưu dưới dạng artifact (`.pkl`):
      * **Nhánh văn bản/email/OCR/ghi âm:** Vector hóa qua `sms_vectorizer.pkl` và phân loại bằng `sms_model.pkl` (`spam` / `ham`), kết hợp kiểm tra thêm URL nếu có trong email/ảnh.
      * **Nhánh đường link (`link`):** Trích xuất đặc trưng qua `extract_url_features` cùng `url_suspicious_tlds.pkl`, phân loại bằng `url_model.pkl` (`phishing` / `benign`).
    * **Tình trạng cập nhật dữ liệu (MVP):** Hiện dùng bộ artifact tĩnh trong `models/` (kèm kịch bản ở `sample_data.py`), chưa nối feed cảnh báo tự động theo thời gian thực từ bên ngoài; khi có thủ đoạn mới cần huấn luyện lại và cập nhật `.pkl`.
    """)

    st.divider()
    st.markdown("#### 2. Cơ sở lý thuyết đánh giá điểm rủi ro (0–100)")
    st.markdown(r"""
    Quy đổi xác suất dự đoán lớp rủi ro (`predict_proba`) thành điểm **0–100**. Điểm mô hình được kết hợp với lớp quy tắc nhận diện thủ đoạn lừa đảo tiếng Việt (có chuẩn hóa không dấu); đây chưa phải xác suất đã hiệu chuẩn:

    * **Với văn bản/email/OCR/ghi âm:** $\text{Điểm rủi ro} = \text{round}\!\left(P(\text{spam} \mid X_{\text{text}}) \times 100\right)$
    * **Với đường link:** $\text{Điểm rủi ro} = \text{round}\!\left(P(\text{phishing} \mid X_{\text{url}}) \times 100\right)$

    **Ngưỡng phân loại (`get_risk_level`):**
    * **✅ An toàn (`< 40`):** Rủi ro thấp.
    * **⚠️ Nghi ngờ (`40`–`69`):** Cần xác minh qua kênh chính thức.
    * **🚨 Nguy hiểm (`>= 70`):** Rủi ro cao, kích hoạt cảnh báo người thân nếu đã bật.

    **Căn cứ chọn ngưỡng:**
    * **Thang chuẩn tham chiếu:** hệ thống chấm điểm mức độ nghiêm trọng CVSS (FIRST.Org, được NVD của Hoa Kỳ áp dụng) chia thang 0–10 thành các dải *Thấp* (dưới 4,0), *Trung bình* (4,0–6,9) và *Cao* (từ 7,0). Nhân với 10, các dải này trùng với ngưỡng 40 và 70 của SafeGuard AI. Đây là cách chia thang theo quy ước, không phải bằng chứng về độ chính xác của mô hình.
    * **Ưu tiên khác nhau ở mỗi ngưỡng:** ngưỡng 40 thấp hơn điểm cắt nhị phân 50 để hạn chế bỏ sót tin lừa đảo; ngưỡng 70 cao hơn để chỉ cảnh báo người thân khi mô hình khá chắc chắn, hạn chế báo nhầm.
    * **Kiểm chứng bằng dữ liệu:** ngưỡng được đối chiếu với precision và recall trên tập kiểm thử của nhóm.
    * **Nguồn:** NIST National Vulnerability Database, *Vulnerability Metrics* (nvd.nist.gov/vuln-metrics/cvss).
    """)

with st.expander("❓ Câu hỏi thường gặp", expanded=False):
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
      <div class="feature"><div class="feature-icon">🔐</div><h3>Không chia sẻ thông tin nhạy cảm</h3>
        <p>Tuyệt đối không dán mã OTP, mật khẩu ngân hàng, số thẻ, mã PIN hoặc số CCCD vào ô kiểm tra.</p></div>
      <div class="feature"><div class="feature-icon">🔗</div><h3>Không bấm link trực tiếp</h3>
        <p>Các đường link được hiển thị ở dạng đã làm an toàn để tránh truy cập nhầm trang giả mạo.</p></div>
      <div class="feature"><div class="feature-icon">🏦</div><h3>Xác minh qua kênh chính thức</h3>
        <p>Khi nghi ngờ, hãy liên hệ hotline hoặc ứng dụng chính thức của ngân hàng để đối chiếu.</p></div>
    </div>
"""), unsafe_allow_html=True)

# ───────────────────────── 8. CHÂN TRANG ─────────────────────────
st.markdown(h(f"""
    <div class="site-footer" role="contentinfo">
      <div class="footer-grid">
        <div><h4>🛡️ SafeGuard AI</h4>
          <p>Trợ lý AI nhận diện tin nhắn SMS, email, ảnh, ghi âm và đường link lừa đảo ngân hàng.</p></div>
        <div><h4>Liên kết nhanh</h4>
          <ul><li><a href="#cong-cu" target="_self">Công cụ kiểm tra</a></li>
              <li><a href="#cach-hoat-dong" target="_self">Cách hoạt động</a></li>
              <li><a href="#an-toan" target="_self">An toàn dữ liệu</a></li></ul></div>
        <div><h4>Liên hệ</h4>
          <p>{esc(TEAM)}<br>Cuộc thi AI Automation Innovation Challenge<br>Email: {esc(CONTACT)}</p></div>
      </div>
      <div class="copyright">© 2026 SafeGuard AI · {esc(TEAM)}. Sản phẩm demo phục vụ cuộc thi, không thay thế tư vấn từ ngân hàng.</div>
    </div>
"""), unsafe_allow_html=True)