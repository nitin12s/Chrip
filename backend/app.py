import hashlib
import json
import os
import secrets
import smtplib
import time
import base64
import binascii
import re
import sqlite3
import logging
from collections import defaultdict
from email.message import EmailMessage
from pathlib import Path
from typing import Dict, List, Optional

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from dotenv import load_dotenv
from fastapi import (
    FastAPI,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

GMAIL_USER = os.getenv("GMAIL_USER", "")
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD", "")
JWT_SECRET = os.getenv("JWT_SECRET", "")
JWT_ALGO = "HS256"
if not JWT_SECRET or JWT_SECRET in {
    "chrip-dev-secret-change-me",
    "change_this_to_a_long_random_secret_key",
    "replace_with_a_64_byte_random_secret",
}:
    raise RuntimeError("JWT_SECRET must be set to a strong random value.")
if len(JWT_SECRET) < 32:
    raise RuntimeError("JWT_SECRET must contain at least 32 characters.")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"
PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

UPLOAD_DIR = BASE_DIR / "uploads"
CHAT_LOG = BASE_DIR / "backups" / "chat_backup.jsonl"
USER_LOG = BASE_DIR / "backups" / "users_backup.jsonl"
DATABASE_PATH = BASE_DIR / "data" / "chrip.db"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
(BASE_DIR / "data").mkdir(parents=True, exist_ok=True)
(BASE_DIR / "backups").mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Chrip Messenger API")
configured_origins = os.getenv("FRONTEND_ORIGINS", "")
allowed_origins = [
    origin.strip() for origin in configured_origins.split(",") if origin.strip()
]
if not allowed_origins:
    raise RuntimeError("FRONTEND_ORIGINS must contain the deployed frontend origins.")
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

otp_store: Dict[str, dict] = {}
users_store: Dict[str, dict] = {}
chat_history: List[dict] = []
active_sockets: Dict[str, set[WebSocket]] = defaultdict(set)
login_attempts: Dict[str, dict] = {}
otp_attempt_records: Dict[str, dict] = {}


class SignupRequest(BaseModel):
    full_name: str
    username: str
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class OTPRequest(BaseModel):
    email: str
    purpose: str = "signup"
    signup: Optional[dict] = None
    password: str = ""


class OTPVerify(BaseModel):
    email: str
    otp: str
    purpose: str = "signup"
    username: str = ""
    full_name: str = ""
    password: str = ""
    new_password: str = ""


class UploadRequest(BaseModel):
    filename: str
    content_type: str = "application/octet-stream"
    data_base64: str
    room: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


def hash_password(password: str, salt: str) -> str:
    return PASSWORD_HASHER.hash(password)


def verify_password(password: str, user: dict) -> bool:
    stored_hash = user.get("password_hash", "")
    if stored_hash.startswith("$argon2"):
        try:
            return PASSWORD_HASHER.verify(stored_hash, password)
        except VerifyMismatchError:
            return False
    legacy_salt = user.get("password_salt", "")
    if legacy_salt:
        legacy_hash = hashlib.sha256((legacy_salt + password).encode("utf-8")).hexdigest()
        return secrets.compare_digest(stored_hash, legacy_hash)
    return False


def hash_otp(otp: str) -> str:
    return hashlib.sha256(otp.encode("utf-8")).hexdigest()


def public_user(user: dict) -> dict:
    return {
        "user_id": user["user_id"],
        "full_name": user["full_name"],
        "username": user["username"],
        "email": user["email"],
    }


def create_jwt_token(user: dict) -> str:
    payload = {
        "sub": user["user_id"],
        "email": user["email"],
        "username": user["username"],
        "full_name": user["full_name"],
        "iat": int(time.time()),
        "exp": int(time.time()) + (30 * 60),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except Exception:
        raise HTTPException(status_code=401, detail="Login session invalid hai.")


def canonical_room(username_a: str, username_b: str) -> str:
    first, second = sorted((username_a.lower(), username_b.lower()))
    return f"direct:{first}:{second}"


def saved_room(username: str) -> str:
    return f"saved:{username.lower()}"


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key="chrip_session",
        value=token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=30 * 60,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key="chrip_session",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


def get_bearer_token(request: Request) -> str:
    authorization = request.headers.get("Authorization", "")
    if authorization.startswith("Bearer "):
        return authorization[7:].strip()
    return request.cookies.get("chrip_session", "")


def payload_from_request(request: Request) -> dict:
    token = get_bearer_token(request)
    if not token:
        raise HTTPException(status_code=401, detail="Login session required.")
    return decode_token(token)


def room_allowed(payload: dict, room: str) -> bool:
    username = payload["username"].lower()
    if room == saved_room(username):
        return True
    if room.startswith("direct:"):
        parts = room.split(":")
        return len(parts) == 3 and username in (parts[1].lower(), parts[2].lower())
    return False


def require_room(payload: dict, room: str) -> None:
    if not room_allowed(payload, room):
        raise HTTPException(status_code=403, detail="You do not have access to this room.")


def send_email_otp(to_email: str, otp: str) -> None:
    configured_user = GMAIL_USER.strip()
    configured_password = GMAIL_APP_PASSWORD.replace(" ", "").strip()
    placeholder_values = {
        "",
        "your_email@gmail.com",
        "your_16_char_app_password",
        "set_the_gmail_app_password_here",
    }

    if (
        configured_user.lower() in placeholder_values
        or configured_password.lower() in placeholder_values
    ):
        raise RuntimeError("GMAIL_USER and GMAIL_APP_PASSWORD must be configured to send OTP emails.")

    msg = EmailMessage()
    msg["Subject"] = "Your Chrip verification code"
    msg["From"] = configured_user
    msg["To"] = to_email
    msg.set_content(
        f"Your Chrip verification code is: {otp}\n\n"
        "This OTP is valid for 5 minutes. Do not share it with anyone."
    )

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as smtp:
            smtp.login(configured_user, configured_password)
            smtp.send_message(msg)
        return
    except smtplib.SMTPAuthenticationError as exc:
        raise RuntimeError("Gmail rejected the configured email or App Password.") from exc
    except (OSError, TimeoutError) as port_465_error:
        logging.warning("Gmail SMTP port 465 is unavailable: %s", port_465_error)

    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as smtp:
            smtp.starttls()
            smtp.login(configured_user, configured_password)
            smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise RuntimeError("Gmail rejected the configured email or App Password.") from exc
    except (OSError, TimeoutError) as exc:
        raise RuntimeError(
            "The hosting network is blocking outbound Gmail SMTP. "
            "Use an email API or hosting plan that permits SMTP/HTTPS email delivery."
        ) from exc
    except smtplib.SMTPException as exc:
        raise RuntimeError("Gmail SMTP rejected the OTP email request.") from exc


def load_persisted_data() -> None:
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                user_id TEXT UNIQUE,
                full_name TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                room TEXT NOT NULL,
                sender TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                data_json TEXT NOT NULL
            )
            """
        )
        connection.execute("CREATE INDEX IF NOT EXISTS idx_messages_room ON messages(room)")

        rows = connection.execute(
            "SELECT email, user_id, full_name, username, password_hash FROM users"
        ).fetchall()
        for email, user_id, full_name, username, password_hash in rows:
            users_store[email] = {
                "user_id": user_id,
                "full_name": full_name,
                "username": username,
                "email": email,
                "password_hash": password_hash,
            }

        message_rows = connection.execute(
            "SELECT data_json FROM messages ORDER BY timestamp ASC"
        ).fetchall()
        chat_history.extend(json.loads(row[0]) for row in message_rows)

        if not rows and USER_LOG.exists():
            with USER_LOG.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        try:
                            user = json.loads(line)
                            persist_user(user)
                        except json.JSONDecodeError:
                            continue
            users_store.clear()
            migrated_rows = connection.execute(
                "SELECT email, user_id, full_name, username, password_hash FROM users"
            ).fetchall()
            for email, user_id, full_name, username, password_hash in migrated_rows:
                users_store[email] = {
                    "user_id": user_id,
                    "full_name": full_name,
                    "username": username,
                    "email": email,
                    "password_hash": password_hash,
                }

        if not message_rows and CHAT_LOG.exists():
            latest_messages: Dict[str, dict] = {}
            with CHAT_LOG.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        try:
                            message = json.loads(line)
                            latest_messages[message["id"]] = message
                        except json.JSONDecodeError:
                            continue
            for message in latest_messages.values():
                persist_message(message)
                chat_history.append(message)


def persist_user(user: dict) -> None:
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO users (email, user_id, full_name, username, password_hash)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(email) DO UPDATE SET
                user_id = excluded.user_id,
                full_name = excluded.full_name,
                username = excluded.username,
                password_hash = excluded.password_hash
            """,
            (
                user["email"],
                user["user_id"],
                user["full_name"],
                user["username"],
                user["password_hash"],
            ),
        )


def persist_message(message: dict) -> None:
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            INSERT INTO messages (id, room, sender, timestamp, data_json)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                room = excluded.room,
                sender = excluded.sender,
                timestamp = excluded.timestamp,
                data_json = excluded.data_json
            """,
            (
                message["id"],
                message.get("room", ""),
                message.get("sender", ""),
                int(message.get("timestamp", 0)),
                json.dumps(message, ensure_ascii=False),
            ),
        )


load_persisted_data()


@app.get("/health")
def health_check():
    return {"status": "ok", "app": "Chrip"}


@app.middleware("http")
async def enforce_origin(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("origin")
        if origin and origin not in allowed_origins:
            return JSONResponse(status_code=403, content={"detail": "Origin is not allowed."})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws: wss:; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/auth/") or request.url.path in {"/users", "/conversations", "/messages", "/upload"}:
        response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/auth/signup")
def signup(req: SignupRequest):
    raise HTTPException(status_code=403, detail="Email OTP verification is required. Use /auth/request-otp.")


@app.post("/auth/login")
def login(req: LoginRequest, response: Response):
    raise HTTPException(status_code=403, detail="Email OTP verification is required. Use /auth/request-otp.")


@app.get("/auth/me")
def auth_me(request: Request):
    payload = payload_from_request(request)
    user = users_store.get(payload["email"].lower())
    if not user:
        raise HTTPException(status_code=401, detail="Login session invalid.")
    return {"user": public_user(user)}


@app.post("/auth/logout")
def logout(response: Response):
    clear_session_cookie(response)
    return {"message": "Logged out."}


@app.post("/auth/change-password")
def change_password(req: ChangePasswordRequest, request: Request, response: Response):
    payload = payload_from_request(request)
    user = users_store.get(payload["email"].lower())
    if not user:
        raise HTTPException(status_code=401, detail="Login session invalid.")
    if not verify_password(req.current_password, user):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if len(req.new_password) < 6:
        raise HTTPException(status_code=400, detail="New password must contain at least 6 characters.")
    if verify_password(req.new_password, user):
        raise HTTPException(status_code=400, detail="New password must be different from the current password.")
    user["password_hash"] = hash_password(req.new_password, "")
    user.pop("password_salt", None)
    persist_user(user)
    clear_session_cookie(response)
    return {"message": "Password changed successfully. Please login again."}


@app.post("/auth/request-otp")
def request_otp(req: OTPRequest):
    email = req.email.strip().lower()
    purpose = req.purpose.strip().lower()
    if purpose not in {"signup", "login", "reset"}:
        raise HTTPException(status_code=400, detail="Invalid OTP purpose.")
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    user = users_store.get(email)
    signup_data = None
    if purpose == "signup":
        if user:
            raise HTTPException(status_code=409, detail="An account already exists with this email.")
        signup = req.signup or {}
        full_name = str(signup.get("full_name", "")).strip()
        username = str(signup.get("username", "")).strip().lower().lstrip("@")
        password = str(signup.get("password", ""))
        if len(full_name) < 2:
            raise HTTPException(status_code=400, detail="Full name must contain at least 2 characters.")
        if not re.fullmatch(r"[a-z0-9_]{3,30}", username):
            raise HTTPException(status_code=400, detail="Username must be 3-30 lowercase letters, numbers or underscores.")
        if len(password) < 6:
            raise HTTPException(status_code=400, detail="Password must contain at least 6 characters.")
        if any(item["username"].lower() == username for item in users_store.values()):
            raise HTTPException(status_code=409, detail="This username is already in use.")
        signup_data = {"full_name": full_name, "username": username, "password": password}
    elif purpose == "login":
        if not user or not verify_password(req.password, user):
            raise HTTPException(status_code=401, detail="The email or password is incorrect.")
    elif not user:
        raise HTTPException(status_code=404, detail="No account exists for this email.")

    now = time.time()
    existing = otp_store.get(email)
    if existing and now - existing["last_sent"] < 60:
        wait_sec = int(60 - (now - existing["last_sent"]))
        raise HTTPException(status_code=429, detail=f"Please try again in {wait_sec} seconds.")
    otp_window = otp_attempt_records.get(email, {"count": 0, "window": now})
    if now - otp_window["window"] >= 3600:
        otp_window = {"count": 0, "window": now}
    if otp_window["count"] >= 5:
        raise HTTPException(status_code=429, detail="Too many OTP requests. Try again later.")
    otp_window["count"] += 1
    otp_attempt_records[email] = otp_window
    otp = str(secrets.randbelow(900000) + 100000)
    otp_store[email] = {
        "hash": hash_otp(otp), "purpose": purpose, "expires_at": now + 300,
        "attempts": 0, "last_sent": now, "signup": signup_data,
    }
    try:
        send_email_otp(email, otp)
    except RuntimeError as exc:
        otp_store.pop(email, None)
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception as exc:
        otp_store.pop(email, None)
        logging.exception("Unable to send OTP email")
        raise HTTPException(status_code=502, detail="Unable to send OTP email. Check Gmail settings and network.")
    return {"message": "OTP sent successfully."}


@app.post("/auth/verify-otp")
def verify_otp(req: OTPVerify, response: Response):
    email = req.email.strip().lower()
    record = otp_store.get(email)
    now = time.time()
    if not record or record.get("purpose") != req.purpose:
        raise HTTPException(status_code=400, detail="Please request a new OTP for this action.")
    if now > record["expires_at"]:
        otp_store.pop(email, None)
        raise HTTPException(status_code=400, detail="The OTP has expired.")
    if record["attempts"] >= 5:
        otp_store.pop(email, None)
        raise HTTPException(status_code=400, detail="Too many incorrect attempts. Please request a new OTP.")
    if not re.fullmatch(r"\d{6}", req.otp.strip()) or not secrets.compare_digest(hash_otp(req.otp.strip()), record["hash"]):
        record["attempts"] += 1
        raise HTTPException(status_code=400, detail="The OTP is incorrect.")

    purpose = record["purpose"]
    if purpose == "signup":
        signup = record.get("signup") or {}
        if email in users_store:
            raise HTTPException(status_code=409, detail="An account already exists with this email.")
        username = signup["username"]
        if any(item["username"].lower() == username for item in users_store.values()):
            raise HTTPException(status_code=409, detail="This username is already in use.")
        user = {
            "user_id": f"usr_{secrets.token_hex(4)}", "full_name": signup["full_name"],
            "username": username, "email": email,
            "password_hash": hash_password(signup["password"], ""),
        }
        users_store[email] = user
        persist_user(user)
    elif purpose == "login":
        user = users_store.get(email)
        if not user:
            raise HTTPException(status_code=404, detail="No account exists for this email.")
    else:
        user = users_store.get(email)
        if not user:
            raise HTTPException(status_code=404, detail="No account exists for this email.")
        if len(req.new_password) < 6:
            raise HTTPException(status_code=400, detail="New password must contain at least 6 characters.")
        if verify_password(req.new_password, user):
            raise HTTPException(status_code=400, detail="New password must be different from the current password.")
        user["password_hash"] = hash_password(req.new_password, "")
        user.pop("password_salt", None)
        persist_user(user)

    otp_store.pop(email, None)
    if purpose == "reset":
        return {"message": "Password reset successfully. Please login with your new password."}
    token = create_jwt_token(user)
    set_session_cookie(response, token)
    return {"user": public_user(user)}


@app.get("/users")
def get_users(request: Request):
    payload = payload_from_request(request)
    current_username = payload["username"]
    return {
        "users": [
            public_user(user)
            for user in users_store.values()
            if user["username"].lower() != current_username.lower()
        ]
    }


@app.get("/conversations")
def get_conversations(request: Request):
    payload = payload_from_request(request)
    username = payload["username"].lower()
    conversation_rooms = set()
    for message in chat_history:
        room = message.get("room", "")
        if room.startswith("direct:"):
            parts = room.split(":")
            if len(parts) == 3 and username in (parts[1], parts[2]):
                conversation_rooms.add(room)

    conversations = []
    for room in sorted(conversation_rooms):
        parts = room.split(":")
        other_username = parts[2] if parts[1] == username else parts[1]
        other = next(
            (public_user(user) for user in users_store.values()
             if user["username"].lower() == other_username),
            None,
        )
        if not other:
            continue
        room_messages = [message for message in chat_history if message.get("room") == room]
        last = room_messages[-1] if room_messages else None
        conversations.append({
            "room": room,
            "user": other,
            "last_message": "" if not last else (
                "This message was deleted" if last.get("deleted") else
                last.get("text") or (last.get("attachment") or {}).get("name", "")
            ),
            "timestamp": "" if not last else last.get("time_label", ""),
        })
    return {"conversations": conversations}


@app.get("/messages")
def get_messages(room: str, request: Request):
    payload = payload_from_request(request)
    require_room(payload, room)
    return {"messages": [message for message in chat_history if message.get("room") == room][-500:]}


@app.post("/upload")
def upload_file(req: UploadRequest, request: Request):
    payload = payload_from_request(request)
    require_room(payload, req.room)
    try:
        data = base64.b64decode(req.data_base64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="Invalid attachment data.")
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File must be smaller than 10 MB.")

    allowed_types = {
        "image/jpeg": (b"\xff\xd8\xff", ".jpg"),
        "image/png": (b"\x89PNG\r\n\x1a\n", ".png"),
        "image/gif": (b"GIF8", ".gif"),
        "application/pdf": (b"%PDF-", ".pdf"),
    }
    expected = allowed_types.get(req.content_type)
    if not expected or not data.startswith(expected[0]):
        raise HTTPException(status_code=400, detail="Only JPEG, PNG, GIF, and PDF files are allowed.")
    if b"<script" in data[:4096].lower() or b"<html" in data[:4096].lower():
        raise HTTPException(status_code=400, detail="Unsafe file content detected.")

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(req.filename).name or "attachment")[:120]
    unique_name = f"{secrets.token_hex(16)}{expected[1]}"
    file_path = UPLOAD_DIR / unique_name
    file_path.write_bytes(data)
    return {
        "name": safe_name,
        "content_type": req.content_type,
        "size": len(data),
        "url": f"/uploads/{unique_name}",
    }


@app.get("/uploads/{filename}")
def download_attachment(filename: str, request: Request):
    payload = payload_from_request(request)
    safe_filename = Path(filename).name
    if safe_filename != filename:
        raise HTTPException(status_code=400, detail="Invalid attachment filename.")
    matching_message = next(
        (
            message for message in chat_history
            if (message.get("attachment") or {}).get("url") == f"/uploads/{safe_filename}"
        ),
        None,
    )
    if not matching_message:
        raise HTTPException(status_code=404, detail="Attachment not found.")
    room = matching_message.get("room", "")
    require_room(payload, room)
    file_path = UPLOAD_DIR / safe_filename
    if not file_path.is_file():
        raise HTTPException(status_code=404, detail="Attachment not found.")
    response = FileResponse(
        path=str(file_path),
        filename=matching_message["attachment"]["name"],
        media_type=matching_message["attachment"]["content_type"],
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Disposition"] = "attachment"
    return response


async def broadcast_room(room: str, payload: dict) -> None:
    if room.startswith("saved:"):
        recipients = {room.removeprefix("saved:")}
    elif room.startswith("direct:"):
        parts = room.split(":")
        recipients = set(parts[1:3]) if len(parts) == 3 else set()
    else:
        recipients = set()
    disconnected: List[tuple[str, WebSocket]] = []
    for recipient in recipients:
        for ws in list(active_sockets.get(recipient.lower(), set())):
            try:
                await ws.send_json(payload)
            except Exception:
                disconnected.append((recipient.lower(), ws))
    for recipient, ws in disconnected:
        active_sockets[recipient].discard(ws)


@app.websocket("/ws")
async def websocket_chat(websocket: WebSocket):
    try:
        token = websocket.cookies.get("chrip_session", "")
        if not token:
            await websocket.close(code=1008)
            return
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        username = payload["username"].lower()
    except Exception:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    active_sockets[username].add(websocket)

    try:
        await websocket.send_json({
            "action": "presence",
            "online": sorted(username for username, sockets in active_sockets.items() if sockets),
        })

        while True:
            raw = await websocket.receive_json()
            action = raw.get("action", "send")
            room = str(raw.get("room", "")).strip()
            if not room_allowed(payload, room):
                await websocket.send_json({"action": "error", "detail": "You do not have access to this room."})
                continue

            if action == "typing":
                recipient = str(raw.get("recipient", "")).lower()
                if room.startswith("direct:") and recipient in room.split(":")[1:]:
                    for ws in list(active_sockets.get(recipient, set())):
                        await ws.send_json({
                            "action": "typing",
                            "room": room,
                            "username": username,
                            "typing": bool(raw.get("typing")),
                        })
                continue

            if action == "read":
                for message in chat_history:
                    if message.get("room") == room and message["sender"] != username:
                        message["status"] = "seen"
                await websocket.send_json({"action": "read_sync", "room": room})
                await broadcast_room(room, {"action": "read_sync", "room": room, "status": "seen"})
                continue

            if action == "edit":
                message_id = raw.get("message_id")
                new_text = str(raw.get("text", "")).strip()
                for message in chat_history:
                    if message.get("id") == message_id and message["sender"] == username:
                        message["text"] = new_text
                        message["edited"] = True
                        persist_message(message)
                        await broadcast_room(room, {"action": "edit", "room": room, "message": message})
                        break
                continue

            if action == "delete":
                message_id = raw.get("message_id")
                for message in chat_history:
                    if message.get("id") == message_id and message["sender"] == username:
                        message["deleted"] = True
                        message["text"] = ""
                        persist_message(message)
                        await broadcast_room(room, {"action": "delete", "room": room, "message_id": message_id})
                        break
                continue

            if action == "react":
                message_id = raw.get("message_id")
                emoji = str(raw.get("emoji", ""))[:8]
                for message in chat_history:
                    if message.get("id") == message_id:
                        reactions = message.setdefault("reactions", {})
                        by_user = reactions.setdefault(emoji, [])
                        if username in by_user:
                            by_user.remove(username)
                        else:
                            by_user.append(username)
                        persist_message(message)
                        await broadcast_room(room, {
                            "action": "react",
                            "room": room,
                            "message_id": message_id,
                            "reactions": reactions,
                        })
                        break
                continue

            if action == "send":
                text = str(raw.get("text", "")).strip()
                attachment = raw.get("attachment")
                if not text and not attachment:
                    continue
                if attachment:
                    attachment_url = str(attachment.get("url", ""))
                    attachment_name = Path(attachment_url).name
                    if attachment_url != f"/uploads/{attachment_name}" or not (UPLOAD_DIR / attachment_name).is_file():
                        await websocket.send_json({"action": "error", "detail": "Invalid attachment."})
                        continue
                    attachment = {
                        "name": str(attachment.get("name", "attachment"))[:120],
                        "content_type": str(attachment.get("content_type", "")),
                        "size": int(attachment.get("size", 0)),
                        "url": attachment_url,
                    }
                message = {
                    "id": secrets.token_hex(8),
                    "room": room,
                    "sender": username,
                    "text": text,
                    "timestamp": int(time.time()),
                    "time_label": time.strftime("%I:%M %p"),
                    "status": "sent",
                    "reply_to": raw.get("reply_to"),
                    "attachment": attachment,
                    "edited": False,
                    "deleted": False,
                    "reactions": {},
                }
                chat_history.append(message)
                persist_message(message)

                await broadcast_room(room, {"action": "message", "room": room, "message": message})

                await websocket.send_json({
                    "action": "message_ack",
                    "room": room,
                    "message_id": message["id"],
                    "status": "sent",
                })
    except WebSocketDisconnect:
        active_sockets[username].discard(websocket)


WEB_DIR = BASE_DIR.parent / "frontend"
if WEB_DIR.exists():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
