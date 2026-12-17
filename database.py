import hashlib
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "safeguard.db")


def get_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    if salt is None:
        salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000
    ).hex()
    return f"{salt}${digest}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return hashlib.sha256(password.encode("utf-8")).hexdigest() == stored_hash
    salt, digest = stored_hash.split("$", 1)
    check_digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000
    ).hex()
    return check_digest == digest


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def};")


def init_db(db_path: str = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                full_name TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                auto_alert INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS trusted_contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                contact_name TEXT NOT NULL,
                phone TEXT NOT NULL,
                relationship TEXT DEFAULT '',
                notify_enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                input_type TEXT NOT NULL,
                content TEXT NOT NULL,
                risk_score REAL NOT NULL DEFAULT 0.0,
                risk_level TEXT NOT NULL DEFAULT 'SAFE',
                verdict TEXT DEFAULT '',
                elapsed_ms REAL NOT NULL DEFAULT 0.0,
                alert_sent INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS alert_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                recipient_label TEXT NOT NULL,
                risk_score TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            );
            """
        )
        _ensure_column(conn, "users", "auto_alert", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "scan_logs", "elapsed_ms", "REAL NOT NULL DEFAULT 0.0")
        conn.commit()

    seed_demo_user(db_path=db_path)


def seed_demo_user(db_path: str = DB_PATH) -> None:
    demo_email = "demo@safeguard.ai"
    with get_connection(db_path) as conn:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (demo_email,)).fetchone()
        if existing:
            return
        now = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
        pw_hash = _hash_password("123")
        cur = conn.execute(
            """
            INSERT INTO users (email, password_hash, full_name, phone, auto_alert, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (demo_email, pw_hash, "Người dùng Demo", "0901234567", 1, now),
        )
        user_id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT INTO trusted_contacts (user_id, contact_name, phone, relationship, notify_enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, "Người thân", "0901234567", "Gia đình", 1, now),
        )
        conn.commit()


def create_user(
    email: str,
    password: str,
    full_name: str = "",
    relative_name: str = "Người thân",
    relative_phone: str = "",
    auto_alert: bool = True,
    db_path: str = DB_PATH,
) -> Tuple[bool, str]:
    init_db(db_path)
    clean_email = (email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        return False, "Vui lòng nhập địa chỉ email hợp lệ."
    if not password or len(password) < 4:
        return False, "Mật khẩu cần ít nhất 4 ký tự."

    now = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
    pw_hash = _hash_password(password)
    clean_phone = (relative_phone or "").strip()
    clean_rel_name = (relative_name or "").strip() or "Người thân"
    clean_full_name = (full_name or "").strip() or "Người dùng mới"

    try:
        with get_connection(db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO users (email, password_hash, full_name, phone, auto_alert, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (clean_email, pw_hash, clean_full_name, clean_phone, 1 if auto_alert else 0, now),
            )
            user_id = int(cur.lastrowid)
            if clean_phone:
                conn.execute(
                    """
                    INSERT INTO trusted_contacts (user_id, contact_name, phone, relationship, notify_enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, clean_rel_name, clean_phone, "Người thân tin cậy", 1 if auto_alert else 0, now),
                )
            conn.commit()
        return True, "Đăng ký tài khoản và lưu vào cơ sở dữ liệu thành công."
    except sqlite3.IntegrityError:
        return False, "Email này đã được đăng ký."


def get_user_profile(email: str, db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    init_db(db_path)
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    with get_connection(db_path) as conn:
        user_row = conn.execute(
            "SELECT id, email, full_name, phone, auto_alert, created_at FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if not user_row:
            return None
        contact_row = conn.execute(
            """
            SELECT id, contact_name, phone, relationship, notify_enabled
            FROM trusted_contacts
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (user_row["id"],),
        ).fetchone()

    rel_name = (contact_row["contact_name"] if contact_row else "") or "Người thân"
    rel_phone = (contact_row["phone"] if contact_row else "") or (user_row["phone"] or "")
    return {
        "id": int(user_row["id"]),
        "email": user_row["email"],
        "full_name": user_row["full_name"] or "Người dùng",
        "relative_name": rel_name,
        "relative_phone": rel_phone,
        "auto_alert": bool(user_row["auto_alert"]),
        "created_at": user_row["created_at"],
    }


def authenticate_user(email: str, password: str, db_path: str = DB_PATH) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    init_db(db_path)
    clean_email = (email or "").strip().lower()
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, email, password_hash FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
    if not row or not _verify_password(password or "", row["password_hash"]):
        return False, "Email hoặc mật khẩu chưa đúng. (Tài khoản mẫu: demo@safeguard.ai / mật khẩu: 123)", None
    profile = get_user_profile(clean_email, db_path=db_path)
    return True, f"Đăng nhập thành công! Xin chào {profile['full_name'] if profile else clean_email}.", profile


def update_relative_contact(
    user_id: int,
    relative_name: str,
    relative_phone: str,
    auto_alert: bool,
    db_path: str = DB_PATH,
) -> Tuple[bool, str]:
    init_db(db_path)
    clean_name = (relative_name or "").strip() or "Người thân"
    clean_phone = (relative_phone or "").strip()
    now = datetime.now().strftime("%H:%M:%S %d/%m/%Y")

    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE users SET phone = ?, auto_alert = ? WHERE id = ?",
            (clean_phone, 1 if auto_alert else 0, user_id),
        )
        existing = conn.execute(
            "SELECT id FROM trusted_contacts WHERE user_id = ? ORDER BY id DESC LIMIT 1",
            (user_id,),
        ).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE trusted_contacts
                SET contact_name = ?, phone = ?, notify_enabled = ?
                WHERE id = ?
                """,
                (clean_name, clean_phone, 1 if auto_alert else 0, existing["id"]),
            )
        elif clean_phone:
            conn.execute(
                """
                INSERT INTO trusted_contacts (user_id, contact_name, phone, relationship, notify_enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, clean_name, clean_phone, "Người thân tin cậy", 1 if auto_alert else 0, now),
            )
        conn.commit()
    return True, "Đã lưu số điện thoại người thân vào cơ sở dữ liệu."


def log_scan_result(
    input_type: str,
    content: str,
    risk_score: float,
    risk_level: str,
    verdict: str = "",
    elapsed_ms: float = 0.0,
    user_id: Optional[int] = None,
    alert_sent: bool = False,
    db_path: str = DB_PATH,
) -> int:
    init_db(db_path)
    now = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_logs (
                user_id, input_type, content, risk_score, risk_level, verdict, elapsed_ms, alert_sent, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                (input_type or "").strip(),
                content,
                float(risk_score),
                (risk_level or "").strip(),
                verdict,
                float(elapsed_ms),
                1 if alert_sent else 0,
                now,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_scan_logs(
    user_id: Optional[int] = None,
    limit: int = 6,
    db_path: str = DB_PATH,
) -> List[Dict[str, Any]]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        if user_id is not None:
            rows = conn.execute(
                """
                SELECT id, user_id, input_type, content, risk_score, risk_level, verdict, elapsed_ms, alert_sent, created_at
                FROM scan_logs
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, user_id, input_type, content, risk_score, risk_level, verdict, elapsed_ms, alert_sent, created_at
                FROM scan_logs
                WHERE user_id IS NULL
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


def clear_scan_logs(user_id: Optional[int] = None, db_path: str = DB_PATH) -> None:
    init_db(db_path)
    with get_connection(db_path) as conn:
        if user_id is not None:
            conn.execute("DELETE FROM scan_logs WHERE user_id = ?", (user_id,))
        else:
            conn.execute("DELETE FROM scan_logs WHERE user_id IS NULL")
        conn.commit()


def log_alert_event(
    recipient_label: str,
    risk_score_label: str,
    message: str,
    user_id: Optional[int] = None,
    db_path: str = DB_PATH,
) -> Tuple[bool, str]:
    init_db(db_path)
    now = datetime.now().strftime("%H:%M:%S %d/%m/%Y")
    with get_connection(db_path) as conn:
        latest = conn.execute(
            "SELECT message FROM alert_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if latest and latest["message"] == message:
            return False, now
        conn.execute(
            """
            INSERT INTO alert_logs (user_id, recipient_label, risk_score, message, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, recipient_label, risk_score_label, message, now),
        )
        conn.commit()
    return True, now


def get_alert_logs(user_id: Optional[int] = None, limit: int = 10, db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        if user_id is not None:
            rows = conn.execute(
                """
                SELECT created_at AS "Thời gian", recipient_label AS "Người nhận",
                       risk_score AS "Điểm rủi ro", message AS "Nội dung cảnh báo"
                FROM alert_logs
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT created_at AS "Thời gian", recipient_label AS "Người nhận",
                       risk_score AS "Điểm rủi ro", message AS "Nội dung cảnh báo"
                FROM alert_logs
                WHERE user_id IS NULL
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


def clear_alert_logs(user_id: Optional[int] = None, db_path: str = DB_PATH) -> None:
    init_db(db_path)
    with get_connection(db_path) as conn:
        if user_id is not None:
            conn.execute("DELETE FROM alert_logs WHERE user_id = ?", (user_id,))
        else:
            conn.execute("DELETE FROM alert_logs WHERE user_id IS NULL")
        conn.commit()


if __name__ == "__main__":
    init_db()
    print(f"Initialized SQLite database at: {DB_PATH}")