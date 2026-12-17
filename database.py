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
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return f"{salt}${digest}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return hashlib.sha256(password.encode("utf-8")).hexdigest() == stored_hash
    salt, digest = stored_hash.split("$", 1)
    check_digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return check_digest == digest


def init_db(db_path: str = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                full_name TEXT DEFAULT '',
                phone TEXT DEFAULT '',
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
                alert_sent INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            );
            """
        )
        conn.commit()


def create_user(
    username: str,
    password: str,
    full_name: str = "",
    phone: str = "",
    db_path: str = DB_PATH,
) -> Tuple[bool, str]:
    init_db(db_path)
    clean_user = username.strip()
    if not clean_user or not password:
        return False, "Tên đăng nhập và mật khẩu không được để trống."
    now = datetime.now().isoformat(timespec="seconds")
    pw_hash = _hash_password(password)
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, full_name, phone, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (clean_user, pw_hash, full_name.strip(), phone.strip(), now),
            )
            conn.commit()
        return True, "Đăng ký tài khoản thành công."
    except sqlite3.IntegrityError:
        return False, "Tên đăng nhập đã tồn tại."


def authenticate_user(username: str, password: str, db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, full_name, phone, created_at FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
    if not row or not _verify_password(password, row["password_hash"]):
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "full_name": row["full_name"],
        "phone": row["phone"],
        "created_at": row["created_at"],
    }


def add_trusted_contact(
    user_id: int,
    contact_name: str,
    phone: str,
    relationship: str = "",
    notify_enabled: bool = True,
    db_path: str = DB_PATH,
) -> Tuple[bool, str]:
    init_db(db_path)
    if not contact_name.strip() or not phone.strip():
        return False, "Vui lòng nhập đầy đủ tên và số điện thoại người thân."
    now = datetime.now().isoformat(timespec="seconds")
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO trusted_contacts (user_id, contact_name, phone, relationship, notify_enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, contact_name.strip(), phone.strip(), relationship.strip(), 1 if notify_enabled else 0, now),
        )
        conn.commit()
    return True, "Đã thêm người thân tin cậy."


def get_trusted_contacts(user_id: int, db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, user_id, contact_name, phone, relationship, notify_enabled, created_at
            FROM trusted_contacts
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def delete_trusted_contact(contact_id: int, user_id: int, db_path: str = DB_PATH) -> bool:
    init_db(db_path)
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "DELETE FROM trusted_contacts WHERE id = ? AND user_id = ?",
            (contact_id, user_id),
        )
        conn.commit()
    return cur.rowcount > 0


def log_scan_result(
    input_type: str,
    content: str,
    risk_score: float,
    risk_level: str,
    verdict: str = "",
    user_id: Optional[int] = None,
    alert_sent: bool = False,
    db_path: str = DB_PATH,
) -> int:
    init_db(db_path)
    now = datetime.now().isoformat(timespec="seconds")
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_logs (user_id, input_type, content, risk_score, risk_level, verdict, alert_sent, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                input_type.strip().upper(),
                content,
                float(risk_score),
                risk_level.strip().upper(),
                verdict,
                1 if alert_sent else 0,
                now,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_scan_logs(
    user_id: Optional[int] = None,
    limit: int = 50,
    db_path: str = DB_PATH,
) -> List[Dict[str, Any]]:
    init_db(db_path)
    with get_connection(db_path) as conn:
        if user_id is not None:
            rows = conn.execute(
                """
                SELECT id, user_id, input_type, content, risk_score, risk_level, verdict, alert_sent, created_at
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
                SELECT id, user_id, input_type, content, risk_score, risk_level, verdict, alert_sent, created_at
                FROM scan_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]


if __name__ == "__main__":
    init_db()
    print(f"Initialized SQLite database at: {DB_PATH}")