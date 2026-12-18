#!/usr/bin/env python3
"""Small same-Wi-Fi room server for The Quiet Square."""

import base64
import hashlib
import hmac
import json
import secrets
import socket
import sqlite3
import sys
import threading
import time
import re
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parent
ROOMS = {}
LOCK = threading.Lock()
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
ROOM_LIFETIME = 5 * 60 * 60
ONLINE_WINDOW = 20
AUTH_DB = ROOT / ".chess_data" / "accounts.sqlite3"
PASSWORD_ITERATIONS = 310_000
SESSION_LIFETIME = 30 * 24 * 60 * 60
AUTH_ATTEMPTS = {}
AUTH_LOCK = threading.Lock()


def new_code():
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))


def valid_square(value):
    return (
        isinstance(value, dict)
        and type(value.get("row")) is int
        and type(value.get("col")) is int
        and 0 <= value["row"] < 8
        and 0 <= value["col"] < 8
    )


class ChessHandler(SimpleHTTPRequestHandler):
    server_version = "QuietSquare/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.log_date_time_string(), fmt % args))

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            self.send_json(200, {"ok": True})
            return
        if path == "/api/auth/me":
            user = self.authenticated_user()
            self.send_json(200, {"authenticated": bool(user), "username": user})
            return
        if path == "/api/games":
            user = self.authenticated_user()
            if not user:
                self.send_json(401, {"error": "Sign in to view your saved games."})
                return
            self.get_games(user)
            return
        if path == "/":
            self.path = "/chess.html"
        elif path not in ("/chess.html", "/login.html", "/faq.html", "/security.html", "/dashboard.html", "/history.html"):
            self.send_json(404, {"error": "Not found."})
            return
        self._page_csp = self.page_csp()
        super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/api/room", "/api/auth", "/api/games"):
            self.send_json(404, {"error": "Not found."})
            return
        if not self.headers.get("Origin") or not self.same_origin():
            self.send_json(403, {"error": "Cross-origin requests are not allowed."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(400, {"error": "Invalid request length."})
            return
        if length < 1 or length > 16384:
            self.send_json(413, {"error": "Request is empty or too large."})
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Request must contain valid JSON."})
            return
        if not isinstance(payload, dict):
            self.send_json(400, {"error": "Invalid request."})
            return

        if path == "/api/auth":
            self.handle_auth(payload)
            return
        if path == "/api/games":
            user = self.authenticated_user()
            if not user:
                self.send_json(401, {"error": "Sign in to save your games."})
                return
            self.save_game(user, payload)
            return

        with LOCK:
            self.expire_rooms()
            action = payload.get("action")
            if action == "create":
                self.create_room(payload)
            elif action == "join":
                self.join_room(payload)
            elif action == "ready":
                self.mark_ready(payload)
            elif action == "poll":
                self.poll_room(payload)
            elif action == "move":
                self.record_move(payload)
            elif action == "finish":
                self.finish_room(payload)
            elif action == "leave":
                self.leave_room(payload)
            else:
                self.send_json(400, {"error": "Unknown room action."})

    def same_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        return urlparse(origin).netloc.lower() == self.headers.get("Host", "").lower()

    @contextmanager
    def database(self):
        AUTH_DB.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(AUTH_DB, timeout=10)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at INTEGER NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS games (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    played_at INTEGER NOT NULL,
                    mode TEXT NOT NULL,
                    difficulty TEXT NOT NULL,
                    result TEXT NOT NULL,
                    move_count INTEGER NOT NULL,
                    moves_json TEXT NOT NULL
                )"""
            )
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_games(self, username):
        with self.database() as connection:
            rows = connection.execute(
                """SELECT games.id, games.played_at, games.mode, games.difficulty,
                          games.result, games.move_count, games.moves_json
                   FROM games JOIN users ON users.id = games.user_id
                   WHERE users.username = ? COLLATE NOCASE
                   ORDER BY games.played_at DESC, games.id DESC LIMIT 100""",
                (username,),
            ).fetchall()
        games = [
            {
                "id": row[0],
                "playedAt": row[1],
                "mode": row[2],
                "difficulty": row[3],
                "result": row[4],
                "moveCount": row[5],
                "moves": json.loads(row[6]),
            }
            for row in rows
        ]
        self.send_json(200, {"ok": True, "games": games})

    def save_game(self, username, payload):
        mode = payload.get("mode")
        difficulty = payload.get("difficulty", "none")
        result = payload.get("result")
        moves = payload.get("moves")
        if mode not in ("bot", "local", "wifi") or result not in ("white", "black", "draw"):
            self.send_json(400, {"error": "Invalid game record."})
            return
        if difficulty not in ("easy", "medium", "hard", "none"):
            self.send_json(400, {"error": "Invalid game difficulty."})
            return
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
            self.send_json(400, {"error": "Invalid game moves."})
            return
        with self.database() as connection:
            user = connection.execute(
                "SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone()
            if not user:
                self.send_json(401, {"error": "Sign in to save your games."})
                return
            connection.execute(
                """INSERT INTO games
                   (user_id, played_at, mode, difficulty, result, move_count, moves_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    user[0],
                    int(time.time()),
                    mode,
                    difficulty,
                    result,
                    len(moves) * 2 - (1 if moves and not moves[-1].get("black") else 0),
                    json.dumps(moves, separators=(",", ":")),
                ),
            )
        self.send_json(201, {"ok": True})

    def auth_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except (ValueError, TypeError):
            return None
        morsel = cookie.get("quiet_square_session")
        return morsel.value if morsel else None

    def authenticated_user(self):
        token = self.auth_token()
        if not token or len(token) > 128:
            return None
        token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
        now = int(time.time())
        with self.database() as connection:
            row = connection.execute(
                """SELECT users.username FROM sessions
                   JOIN users ON users.id = sessions.user_id
                   WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
                (token_hash, now),
            ).fetchone()
            connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        return row[0] if row else None

    def send_json(self, status, data):
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        cookie = getattr(self, "_session_cookie", None)
        if cookie:
            self.send_header("Set-Cookie", cookie)
            del self._session_cookie
        self.end_headers()
        self.wfile.write(body)

    def page_csp(self):
        path = urlparse(self.path).path
        page = ROOT / path.lstrip("/")
        try:
            source = page.read_text(encoding="utf-8")
        except OSError:
            return ""
        hashes = []
        for script in re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", source, re.I | re.S):
            digest = hashlib.sha256(script.encode("utf-8")).digest()
            hashes.append("'sha256-%s'" % base64.b64encode(digest).decode("ascii"))
        scripts = " ".join(dict.fromkeys(hashes)) or "'none'"
        return (
            "default-src 'self'; script-src 'self' %s; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        ) % scripts

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        csp = getattr(self, "_page_csp", "")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        super().end_headers()

    def auth_rate_limited(self):
        now = time.time()
        address = self.client_address[0]
        with AUTH_LOCK:
            attempts = [stamp for stamp in AUTH_ATTEMPTS.get(address, []) if now - stamp < 900]
            AUTH_ATTEMPTS[address] = attempts
            if len(attempts) >= 10:
                return True
            attempts.append(now)
            return False

    def hash_password(self, password, salt=None):
        salt = salt or secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
        )
        return "pbkdf2_sha256$%d$%s$%s" % (
            PASSWORD_ITERATIONS,
            salt.hex(),
            digest.hex(),
        )

    def verify_password(self, password, encoded):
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

    def handle_auth(self, payload):
        action = payload.get("action")
        if action == "logout":
            token = self.auth_token()
            if token:
                digest = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
                with self.database() as connection:
                    connection.execute("DELETE FROM sessions WHERE token_hash = ?", (digest,))
            self._session_cookie = "quiet_square_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            self.send_json(200, {"ok": True})
            return
        if action not in ("register", "login"):
            self.send_json(400, {"error": "Unknown account action."})
            return
        if self.auth_rate_limited():
            self.send_json(429, {"error": "Too many attempts. Please wait 15 minutes and try again."})
            return
        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_]{3,32}", username):
            self.send_json(400, {"error": "Username must be 3–32 letters, numbers, or underscores."})
            return
        if not isinstance(password, str) or not 12 <= len(password) <= 128:
            self.send_json(400, {"error": "Password must be between 12 and 128 characters."})
            return
        with self.database() as connection:
            row = connection.execute(
                "SELECT id, password_hash FROM users WHERE username = ? COLLATE NOCASE",
                (username,),
            ).fetchone()
            if action == "register":
                if row:
                    self.send_json(409, {"error": "That username is already in use."})
                    return
                try:
                    cursor = connection.execute(
                        """INSERT INTO users
                           (username, password_hash, created_at)
                           VALUES (?, ?, ?)""",
                        (username, self.hash_password(password), int(time.time())),
                    )
                except sqlite3.IntegrityError:
                    self.send_json(409, {"error": "That username is already in use."})
                    return
                user_id = cursor.lastrowid
                saved_username = username
            else:
                if not row or not self.verify_password(password, row[1]):
                    self.hash_password(password, bytes(16))
                    self.send_json(401, {"error": "Username or password is incorrect."})
                    return
                user_id, saved_username = row

            token = secrets.token_urlsafe(32)
            expires = int(time.time()) + SESSION_LIFETIME
            connection.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (hashlib.sha256(token.encode("ascii")).hexdigest(), user_id, expires),
            )
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
        self._session_cookie = (
            "quiet_square_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s"
            % (token, SESSION_LIFETIME, secure)
        )
        self.send_json(200, {"ok": True, "username": saved_username})

    def expire_rooms(self):
        cutoff = time.time() - ROOM_LIFETIME
        expired = [code for code, room in ROOMS.items() if room["updated"] < cutoff]
        for code in expired:
            del ROOMS[code]

    def get_room_and_color(self, payload):
        code = str(payload.get("code", "")).upper()
        token = payload.get("token")
        room = ROOMS.get(code)
        if not room or not isinstance(token, str):
            return None, None
        if secrets.compare_digest(room["players"]["white"], token):
            return room, "white"
        black_token = room["players"]["black"]
        if black_token and secrets.compare_digest(black_token, token):
            return room, "black"
        return None, None

    def room_error(self):
        self.send_json(404, {"error": "Room not found, or this device is no longer connected."})

    def create_room(self, payload):
        code = new_code()
        while code in ROOMS:
            code = new_code()
        token = secrets.token_urlsafe(32)
        now = time.time()
        control = payload.get("timeControl", {})
        if not isinstance(control, dict):
            self.send_json(400, {"error": "Invalid time control."})
            return
        try:
            seconds = int(control.get("seconds", 0))
            increment = int(control.get("increment", 0))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "Invalid time control."})
            return
        if seconds < 0 or seconds > 3600 or increment < 0 or increment > 60:
            self.send_json(400, {"error": "Time control is outside the supported range."})
            return
        ROOMS[code] = {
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
        self.send_json(200, {"ok": True, "code": code, "token": token, "color": "white", "timeControl": ROOMS[code]["time_control"]})

    def join_room(self, payload):
        code = str(payload.get("code", "")).strip().upper()
        room = ROOMS.get(code)
        if not room:
            self.send_json(404, {"error": "That room code was not found. Ask the host for a new code."})
            return
        if room["players"]["black"]:
            self.send_json(409, {"error": "This room already has two players."})
            return
        token = secrets.token_urlsafe(32)
        room["players"]["black"] = token
        room["status"] = "waiting"
        room["updated"] = time.time()
        room["turn_started"] = room["updated"]
        room["last_seen"]["black"] = room["updated"]
        self.send_json(200, {"ok": True, "code": code, "token": token, "color": "black", "timeControl": room["time_control"]})

    def mark_ready(self, payload):
        room, color = self.get_room_and_color(payload)
        if not room:
            self.room_error()
            return
        if not room["players"]["black"]:
            self.send_json(409, {"error": "A second player must join before the game can start."})
            return
        if room["status"] == "finished":
            self.send_json(409, {"error": "This room has already finished."})
            return
        room["ready"][color] = True
        room["updated"] = time.time()
        if all(room["ready"].values()):
            room["status"] = "active"
            room["turn_started"] = room["updated"]
        self.send_json(200, {"ok": True, "status": room["status"], "ready": room["ready"]})

    def poll_room(self, payload):
        room, color = self.get_room_and_color(payload)
        if not room:
            self.room_error()
            return
        now = time.time()
        room["last_seen"][color] = now
        room["updated"] = now
        timed_out = self.settle_clock(room, now)
        try:
            after = max(0, min(int(payload.get("after", 0)), len(room["moves"])))
        except (TypeError, ValueError):
            self.send_json(400, {"error": "Invalid move cursor."})
            return
        opponent = "black" if color == "white" else "white"
        opponent_online = bool(
            room["players"][opponent]
            and now - room["last_seen"][opponent] <= ONLINE_WINDOW
        )
        self.send_json(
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

    def settle_clock(self, room, now):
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

    def record_move(self, payload):
        room, color = self.get_room_and_color(payload)
        if not room:
            self.room_error()
            return
        if room["status"] != "active":
            self.send_json(409, {"error": "Wait for the other player to join."})
            return
        expected_color = "white" if len(room["moves"]) % 2 == 0 else "black"
        if color != expected_color:
            self.send_json(409, {"error": "It is not your turn."})
            return
        move = payload.get("move")
        if not isinstance(move, dict) or not valid_square(move.get("from")) or not valid_square(move.get("to")):
            self.send_json(400, {"error": "Invalid move coordinates."})
            return
        promotion = move.get("promotion", "q")
        if promotion not in ("q", "r", "b", "n"):
            self.send_json(400, {"error": "Invalid promotion piece."})
            return
        now = time.time()
        if self.settle_clock(room, now):
            self.send_json(409, {"error": "The clock ran out before that move.", "result": room["result"]})
            return
        room["moves"].append(
            {"from": move["from"], "to": move["to"], "promotion": promotion, "color": color}
        )
        room["clocks"][color] += room["time_control"]["increment"]
        room["turn_started"] = now
        room["updated"] = now
        room["last_seen"][color] = now
        self.send_json(200, {"ok": True, "ply": len(room["moves"]), "clocks": room["clocks"], "turnStarted": now, "serverTime": now})

    def finish_room(self, payload):
        room, _ = self.get_room_and_color(payload)
        if not room:
            self.room_error()
            return
        result = payload.get("result")
        if result not in ("white", "black", "draw"):
            self.send_json(400, {"error": "Invalid game result."})
            return
        reason = payload.get("reason", "resignation")
        if reason not in ("resignation", "timeout", "checkmate", "stalemate"):
            self.send_json(400, {"error": "Invalid game finish reason."})
            return
        room["status"] = "finished"
        room["result"] = result
        room["finish_reason"] = reason
        room["updated"] = time.time()
        self.send_json(200, {"ok": True})

    def leave_room(self, payload):
        room, color = self.get_room_and_color(payload)
        if not room:
            self.send_json(200, {"ok": True})
            return
        room["last_seen"][color] = 0
        room["updated"] = time.time()
        self.send_json(200, {"ok": True})


def lan_addresses():
    addresses = set()
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM):
            address = item[4][0]
            if not address.startswith("127."):
                addresses.add(address)
    except OSError:
        pass
    return sorted(addresses)


def main():
    try:
        port = int(sys.argv[1]) if len(sys.argv) > 1 else 8766
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        print("Usage: python chess_server.py [port]")
        raise SystemExit(2)

    server = ThreadingHTTPServer(("0.0.0.0", port), ChessHandler)
    server.daemon_threads = True
    print("The Quiet Square is running. Keep this window open.")
    print("On this computer: http://127.0.0.1:%d/chess.html" % port)
    addresses = lan_addresses()
    for address in addresses:
        print("On the same Wi-Fi: http://%s:%d/chess.html" % (address, port))
    if not addresses:
        print("Find this computer's Wi-Fi IPv4 address to connect another device.")
    print("Press Ctrl+C to stop the server.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping The Quiet Square.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
