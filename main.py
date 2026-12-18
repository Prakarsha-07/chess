import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from psycopg.rows import dict_row


ROOT = Path(__file__).resolve().parent
PAGE_NAMES = {
    "chess.html",
    "login.html",
    "faq.html",
    "security.html",
    "dashboard.html",
    "history.html",
}
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
ROOM_LIFETIME = 5 * 60 * 60
ONLINE_WINDOW = 20
PASSWORD_ITERATIONS = 310_000
SESSION_LIFETIME = 30 * 24 * 60 * 60
MAX_REQUEST_SIZE = 16_384
_SCHEMA_READY = False
_SCHEMA_LOCK = threading.Lock()
logger = logging.getLogger("quiet-square")

app = FastAPI(title="The Quiet Square")


class DatabaseConfigurationError(Exception):
    pass


def api_response(status_code, data):
    return JSONResponse(
        status_code=status_code,
        content=data,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def database_url():
    url = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")
    if not url:
        raise DatabaseConfigurationError("DATABASE_URL is not configured.")
    return url


def initialize_schema(connection):
    connection.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id BIGSERIAL PRIMARY KEY,
            username TEXT NOT NULL,
            username_key TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at BIGINT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at BIGINT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS games (
            id BIGSERIAL PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            played_at BIGINT NOT NULL,
            mode TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            result TEXT NOT NULL,
            move_count INTEGER NOT NULL,
            moves_json TEXT NOT NULL
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS games_user_played_idx ON games(user_id, played_at DESC)"
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS rooms (
            code TEXT PRIMARY KEY,
            state_json TEXT NOT NULL,
            updated_at DOUBLE PRECISION NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS auth_attempts (
            key_hash TEXT PRIMARY KEY,
            window_start BIGINT NOT NULL,
            attempts INTEGER NOT NULL
        )"""
    )


@contextmanager
def database():
    global _SCHEMA_READY
    connection = psycopg.connect(
        database_url(),
        connect_timeout=8,
        row_factory=dict_row,
    )
    try:
        if not _SCHEMA_READY:
            with _SCHEMA_LOCK:
                if not _SCHEMA_READY:
                    initialize_schema(connection)
                    connection.commit()
                    _SCHEMA_READY = True
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


@app.exception_handler(DatabaseConfigurationError)
async def database_configuration_error(request, exc):
    logger.error("%s", exc)
    return api_response(503, {"error": "The account and multiplayer service is not configured yet."})


@app.exception_handler(psycopg.Error)
async def database_error(request, exc):
    logger.exception("Database request failed for %s", request.url.path)
    return api_response(503, {"error": "The account and multiplayer service is temporarily unavailable."})


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path in ("/",) or request.url.path.endswith(".html"):
        page_name = "chess.html" if request.url.path == "/" else request.url.path.lstrip("/")
        if page_name in PAGE_NAMES:
            try:
                source = (ROOT / page_name).read_text(encoding="utf-8")
            except OSError:
                source = ""
            hashes = []
            for script in re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", source, re.I | re.S):
                digest = hashlib.sha256(script.encode("utf-8")).digest()
                hashes.append("'sha256-%s'" % base64.b64encode(digest).decode("ascii"))
            script_sources = " ".join(dict.fromkeys(hashes)) or "'none'"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' %s; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
                "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
            ) % script_sources
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def same_origin(request):
    origin = request.headers.get("origin")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    host = host.split(",", 1)[0].strip().lower()
    if not origin or not host:
        return False
    parsed = urlparse(origin)
    return parsed.scheme in ("http", "https") and parsed.netloc.lower() == host


async def request_payload(request):
    length = request.headers.get("content-length")
    if length:
        try:
            if int(length) < 1:
                return None, api_response(400, {"error": "Request must contain valid JSON."})
        except ValueError:
            return None, api_response(400, {"error": "Invalid request length."})
    body = await request.body()
    if len(body) > MAX_REQUEST_SIZE:
        return None, api_response(413, {"error": "Request is empty or too large."})
    if not body:
        return None, api_response(400, {"error": "Request must contain valid JSON."})
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None, api_response(400, {"error": "Request must contain valid JSON."})
    if not isinstance(payload, dict):
        return None, api_response(400, {"error": "Invalid request."})
    return payload, None


def auth_token(request):
    token = request.cookies.get("quiet_square_session")
    return token if isinstance(token, str) and len(token) <= 128 else None


def authenticated_user(connection, request):
    token = auth_token(request)
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    now = int(time.time())
    row = connection.execute(
        """SELECT users.username FROM sessions
           JOIN users ON users.id = sessions.user_id
           WHERE sessions.token_hash = %s AND sessions.expires_at > %s""",
        (token_hash, now),
    ).fetchone()
    connection.execute("DELETE FROM sessions WHERE expires_at <= %s", (now,))
    return row["username"] if row else None


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return "pbkdf2_sha256$%d$%s$%s" % (
        PASSWORD_ITERATIONS,
        salt.hex(),
        digest.hex(),
    )


def verify_password(password, encoded):
    try:
        algorithm, rounds, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "pbkdf2_sha256" or int(rounds) != PASSWORD_ITERATIONS:
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def auth_attempt_allowed(connection, request, username):
    forwarded_for = request.headers.get("x-forwarded-for", "")
    address = forwarded_for.split(",", 1)[0].strip()
    if not address and request.client:
        address = request.client.host
    key = hashlib.sha256(
        ("%s:%s" % (address, username.lower())).encode("utf-8")
    ).hexdigest()
    now = int(time.time())
    row = connection.execute(
        """INSERT INTO auth_attempts (key_hash, window_start, attempts)
           VALUES (%s, %s, 1)
           ON CONFLICT (key_hash) DO UPDATE SET
               window_start = CASE
                   WHEN auth_attempts.window_start <= EXCLUDED.window_start - 900
                   THEN EXCLUDED.window_start ELSE auth_attempts.window_start END,
               attempts = CASE
                   WHEN auth_attempts.window_start <= EXCLUDED.window_start - 900
                   THEN 1 ELSE auth_attempts.attempts + 1 END
           RETURNING attempts""",
        (key, now),
    ).fetchone()
    connection.execute(
        "DELETE FROM auth_attempts WHERE window_start < %s",
        (now - 3600,),
    )
    return row["attempts"] <= 10


def cookie_secure(request):
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"


@app.get("/api/health")
def health():
    with database() as connection:
        connection.execute("SELECT 1")
    return api_response(200, {"ok": True})


@app.get("/api/auth/me")
def auth_me(request: Request):
    with database() as connection:
        username = authenticated_user(connection, request)
    return api_response(200, {"authenticated": bool(username), "username": username})


@app.post("/api/auth")
async def auth(request: Request):
    if not same_origin(request):
        return api_response(403, {"error": "Cross-origin requests are not allowed."})
    payload, error = await request_payload(request)
    if error:
        return error
    action = payload.get("action")
    token = auth_token(request)
    if action == "logout":
        if token:
            token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
            with database() as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = %s", (token_hash,))
        response = api_response(200, {"ok": True})
        response.delete_cookie(
            "quiet_square_session",
            path="/",
            httponly=True,
            samesite="strict",
            secure=cookie_secure(request),
        )
        return response
    if action not in ("register", "login"):
        return api_response(400, {"error": "Unknown account action."})
    username = payload.get("username")
    password = payload.get("password")
    rate_key = username if isinstance(username, str) else ""
    with database() as connection:
        if not auth_attempt_allowed(connection, request, rate_key):
            return api_response(429, {"error": "Too many attempts. Please wait 15 minutes and try again."})
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_]{3,32}", username):
            return api_response(400, {"error": "Username must be 3–32 letters, numbers, or underscores."})
        if not isinstance(password, str) or not 12 <= len(password) <= 128:
            return api_response(400, {"error": "Password must be between 12 and 128 characters."})
        username_key = username.lower()
        row = connection.execute(
            "SELECT id, username, password_hash FROM users WHERE username_key = %s",
            (username_key,),
        ).fetchone()
        if action == "register":
            if row:
                return api_response(409, {"error": "That username is already in use."})
            row = connection.execute(
                """INSERT INTO users (username, username_key, password_hash, created_at)
                   VALUES (%s, %s, %s, %s)
                   ON CONFLICT (username_key) DO NOTHING
                   RETURNING id, username""",
                (username, username_key, hash_password(password), int(time.time())),
            ).fetchone()
            if not row:
                return api_response(409, {"error": "That username is already in use."})
            user_id = row["id"]
            saved_username = row["username"]
        else:
            if not row or not verify_password(password, row["password_hash"]):
                hash_password(password, bytes(16))
                return api_response(401, {"error": "Username or password is incorrect."})
            user_id = row["id"]
            saved_username = row["username"]
        session_token = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + SESSION_LIFETIME
        connection.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
            (
                hashlib.sha256(session_token.encode("ascii")).hexdigest(),
                user_id,
                expires_at,
            ),
        )
    response = api_response(200, {"ok": True, "username": saved_username})
    response.set_cookie(
        "quiet_square_session",
        session_token,
        max_age=SESSION_LIFETIME,
        path="/",
        httponly=True,
        secure=cookie_secure(request),
        samesite="strict",
    )
    return response


@app.get("/api/games")
def get_games(request: Request):
    with database() as connection:
        username = authenticated_user(connection, request)
        if not username:
            return api_response(401, {"error": "Sign in to view your saved games."})
        rows = connection.execute(
            """SELECT games.id, games.played_at, games.mode, games.difficulty,
                      games.result, games.move_count, games.moves_json
               FROM games JOIN users ON users.id = games.user_id
               WHERE users.username_key = %s
               ORDER BY games.played_at DESC, games.id DESC LIMIT 100""",
            (username.lower(),),
        ).fetchall()
    games = [
        {
            "id": row["id"],
            "playedAt": row["played_at"],
            "mode": row["mode"],
            "difficulty": row["difficulty"],
            "result": row["result"],
            "moveCount": row["move_count"],
            "moves": json.loads(row["moves_json"]),
        }
        for row in rows
    ]
    return api_response(200, {"ok": True, "games": games})


@app.post("/api/games")
async def save_game(request: Request):
    if not same_origin(request):
        return api_response(403, {"error": "Cross-origin requests are not allowed."})
    payload, error = await request_payload(request)
    if error:
        return error
    mode = payload.get("mode")
    difficulty = payload.get("difficulty", "none")
    result = payload.get("result")
    moves = payload.get("moves")
    if mode not in ("bot", "local", "wifi") or result not in ("white", "black", "draw"):
        return api_response(400, {"error": "Invalid game record."})
    if difficulty not in ("easy", "medium", "hard", "none"):
        return api_response(400, {"error": "Invalid game difficulty."})
    if (
        not isinstance(moves, list)
        or len(moves) > 400
        or any(
            not isinstance(move, dict)
            or not isinstance(move.get("white", ""), str)
            or len(move.get("white", "")) > 20
            or not isinstance(move.get("black", ""), str)
            or len(move.get("black", "")) > 20
            for move in moves
        )
    ):
        return api_response(400, {"error": "Invalid game moves."})
    with database() as connection:
        username = authenticated_user(connection, request)
        if not username:
            return api_response(401, {"error": "Sign in to save your games."})
        user = connection.execute(
            "SELECT id FROM users WHERE username_key = %s",
            (username.lower(),),
        ).fetchone()
        if not user:
            return api_response(401, {"error": "Sign in to save your games."})
        move_count = len(moves) * 2 - (1 if moves and not moves[-1].get("black") else 0)
        connection.execute(
            """INSERT INTO games
               (user_id, played_at, mode, difficulty, result, move_count, moves_json)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (
                user["id"],
                int(time.time()),
                mode,
                difficulty,
                result,
                move_count,
                json.dumps(moves, separators=(",", ":")),
            ),
        )
    return api_response(201, {"ok": True})


def valid_square(value):
    return (
        isinstance(value, dict)
        and type(value.get("row")) is int
        and type(value.get("col")) is int
        and 0 <= value["row"] < 8
        and 0 <= value["col"] < 8
    )


def new_code():
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))


def room_response(status_code, data):
    return api_response(status_code, data)


def get_room_and_color(room, payload):
    token = payload.get("token")
    if not isinstance(token, str):
        return None
    if secrets.compare_digest(room["players"]["white"], token):
        return "white"
    black_token = room["players"]["black"]
    if black_token and secrets.compare_digest(black_token, token):
        return "black"
    return None


def settle_clock(room, now):
    if room["status"] != "active" or not room["time_control"]["seconds"] or room["turn_started"] is None:
        return False
    color = "white" if len(room["moves"]) % 2 == 0 else "black"
    elapsed = max(0, now - room["turn_started"])
    room["clocks"][color] = max(0, room["clocks"][color] - elapsed)
    room["turn_started"] = now
    if room["clocks"][color] <= 0:
        room["status"] = "finished"
        room["result"] = "black" if color == "white" else "white"
        room["finish_reason"] = "timeout"
        room["updated"] = now
        return True
    return False


def store_room(connection, code, room, now):
    room["updated"] = now
    connection.execute(
        "UPDATE rooms SET state_json = %s, updated_at = %s WHERE code = %s",
        (json.dumps(room, separators=(",", ":")), now, code),
    )


def room_action(connection, payload):
    now = time.time()
    connection.execute(
        "DELETE FROM rooms WHERE updated_at < %s",
        (now - ROOM_LIFETIME,),
    )
    action = payload.get("action")
    if action == "create":
        control = payload.get("timeControl", {})
        if not isinstance(control, dict):
            return room_response(400, {"error": "Invalid time control."})
        try:
            seconds = int(control.get("seconds", 0))
            increment = int(control.get("increment", 0))
        except (TypeError, ValueError):
            return room_response(400, {"error": "Invalid time control."})
        if seconds < 0 or seconds > 3600 or increment < 0 or increment > 60:
            return room_response(400, {"error": "Time control is outside the supported range."})
        token = secrets.token_urlsafe(32)
        for _ in range(10):
            code = new_code()
            room = {
                "players": {"white": token, "black": None},
                "ready": {"white": False, "black": False},
                "moves": [],
                "status": "waiting",
                "result": None,
                "finish_reason": None,
                "time_control": {"seconds": seconds, "increment": increment},
                "clocks": {"white": seconds, "black": seconds},
                "turn_started": None,
                "updated": now,
                "last_seen": {"white": now, "black": 0},
            }
            inserted = connection.execute(
                """INSERT INTO rooms (code, state_json, updated_at)
                   VALUES (%s, %s, %s)
                   ON CONFLICT (code) DO NOTHING
                   RETURNING code""",
                (code, json.dumps(room, separators=(",", ":")), now),
            ).fetchone()
            if inserted:
                return room_response(
                    200,
                    {
                        "ok": True,
                        "code": code,
                        "token": token,
                        "color": "white",
                        "timeControl": room["time_control"],
                    },
                )
        raise RuntimeError("Unable to allocate a unique Wi-Fi room code.")

    code = str(payload.get("code", "")).strip().upper()
    row = connection.execute(
        "SELECT state_json FROM rooms WHERE code = %s FOR UPDATE",
        (code,),
    ).fetchone()
    if not row:
        if action == "leave":
            return room_response(200, {"ok": True})
        if action == "join":
            return room_response(404, {"error": "That room code was not found. Ask the host for a new code."})
        return room_response(404, {"error": "Room not found, or this device is no longer connected."})
    room = json.loads(row["state_json"])

    if action == "join":
        if room["players"]["black"]:
            return room_response(409, {"error": "This room already has two players."})
        token = secrets.token_urlsafe(32)
        room["players"]["black"] = token
        room["status"] = "waiting"
        room["updated"] = now
        room["turn_started"] = now
        room["last_seen"]["black"] = now
        store_room(connection, code, room, now)
        return room_response(
            200,
            {
                "ok": True,
                "code": code,
                "token": token,
                "color": "black",
                "timeControl": room["time_control"],
            },
        )

    color = get_room_and_color(room, payload)
    if not color:
        return room_response(404, {"error": "Room not found, or this device is no longer connected."})

    if action == "ready":
        if not room["players"]["black"]:
            return room_response(409, {"error": "A second player must join before the game can start."})
        if room["status"] == "finished":
            return room_response(409, {"error": "This room has already finished."})
        room["ready"][color] = True
        room["updated"] = now
        if all(room["ready"].values()):
            room["status"] = "active"
            room["turn_started"] = now
        store_room(connection, code, room, now)
        return room_response(200, {"ok": True, "status": room["status"], "ready": room["ready"]})

    if action == "poll":
        try:
            after = max(0, min(int(payload.get("after", 0)), len(room["moves"])))
        except (TypeError, ValueError):
            return room_response(400, {"error": "Invalid move cursor."})
        room["last_seen"][color] = now
        room["updated"] = now
        timed_out = settle_clock(room, now)
        opponent = "black" if color == "white" else "white"
        opponent_online = bool(
            room["players"][opponent]
            and now - room["last_seen"][opponent] <= ONLINE_WINDOW
        )
        store_room(connection, code, room, now)
        return room_response(
            200,
            {
                "ok": True,
                "status": room["status"],
                "ready": room["ready"],
                "result": room["result"],
                "finishReason": room["finish_reason"],
                "color": color,
                "opponentOnline": opponent_online,
                "ply": len(room["moves"]),
                "moves": room["moves"][after:],
                "clocks": room["clocks"],
                "timeControl": room["time_control"],
                "turnStarted": room["turn_started"],
                "serverTime": now,
                "timedOut": timed_out,
            },
        )

    if action == "move":
        if room["status"] != "active":
            return room_response(409, {"error": "Wait for the other player to join."})
        expected_color = "white" if len(room["moves"]) % 2 == 0 else "black"
        if color != expected_color:
            return room_response(409, {"error": "It is not your turn."})
        move = payload.get("move")
        if not isinstance(move, dict) or not valid_square(move.get("from")) or not valid_square(move.get("to")):
            return room_response(400, {"error": "Invalid move coordinates."})
        promotion = move.get("promotion", "q")
        if promotion not in ("q", "r", "b", "n"):
            return room_response(400, {"error": "Invalid promotion piece."})
        if settle_clock(room, now):
            store_room(connection, code, room, now)
            return room_response(
                409,
                {"error": "The clock ran out before that move.", "result": room["result"]},
            )
        room["moves"].append(
            {"from": move["from"], "to": move["to"], "promotion": promotion, "color": color}
        )
        room["clocks"][color] += room["time_control"]["increment"]
        room["turn_started"] = now
        room["last_seen"][color] = now
        store_room(connection, code, room, now)
        return room_response(
            200,
            {
                "ok": True,
                "ply": len(room["moves"]),
                "clocks": room["clocks"],
                "turnStarted": now,
                "serverTime": now,
            },
        )

    if action == "finish":
        result = payload.get("result")
        if result not in ("white", "black", "draw"):
            return room_response(400, {"error": "Invalid game result."})
        reason = payload.get("reason", "resignation")
        if reason not in ("resignation", "timeout", "checkmate", "stalemate"):
            return room_response(400, {"error": "Invalid game finish reason."})
        room["status"] = "finished"
        room["result"] = result
        room["finish_reason"] = reason
        store_room(connection, code, room, now)
        return room_response(200, {"ok": True})

    if action == "leave":
        room["last_seen"][color] = 0
        store_room(connection, code, room, now)
        return room_response(200, {"ok": True})

    return room_response(400, {"error": "Unknown room action."})


@app.post("/api/room")
async def room(request: Request):
    if not same_origin(request):
        return api_response(403, {"error": "Cross-origin requests are not allowed."})
    payload, error = await request_payload(request)
    if error:
        return error
    action = payload.get("action")
    if action not in ("create", "join", "ready", "poll", "move", "finish", "leave"):
        return api_response(400, {"error": "Unknown room action."})
    with database() as connection:
        return room_action(connection, payload)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(ROOT / "chess.html")


@app.get("/{page_name}", include_in_schema=False)
def page(page_name: str):
    if page_name not in PAGE_NAMES:
        return api_response(404, {"error": "Not found."})
    return FileResponse(ROOT / page_name)
