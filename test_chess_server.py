import http.cookiejar
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from http.server import ThreadingHTTPServer


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import chess_server


class ChessServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        chess_server.AUTH_DB = Path(cls.temp_dir.name) / "accounts.sqlite3"
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), chess_server.ChessHandler)
        cls.server.daemon_threads = False
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
        cls.temp_dir.cleanup()

    def setUp(self):
        chess_server.AUTH_ATTEMPTS.clear()
        with chess_server.LOCK:
            chess_server.ROOMS.clear()
        if chess_server.AUTH_DB.exists():
            with closing(sqlite3.connect(chess_server.AUTH_DB)) as connection, connection:
                connection.execute("DELETE FROM games")
                connection.execute("DELETE FROM sessions")
                connection.execute("DELETE FROM users")
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def request(self, path, payload=None, origin=True):
        headers = {}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
            if origin:
                headers["Origin"] = self.origin
        request = urllib.request.Request(
            self.origin + path, data=data, headers=headers
        )
        try:
            response = self.opener.open(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        body = response.read()
        result = json.loads(body) if response.headers.get("Content-Type", "").startswith("application/json") else None
        return response.status, response.headers, result, body

    def test_auth_register_session_logout_and_security_headers(self):
        status, headers, result, _ = self.request(
            "/api/auth",
            {"action": "register", "username": "quiet_player", "email": "quiet.player@gmail.com", "password": "a-unique-long-passphrase"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["username"], "quiet_player")
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])

        status, _, result, _ = self.request("/api/auth/me")
        self.assertEqual(status, 200)
        self.assertTrue(result["authenticated"])

        status, _, result, _ = self.request("/api/auth", {"action": "logout"})
        self.assertEqual(status, 200)
        self.assertTrue(result["ok"])
        status, _, result, _ = self.request("/api/auth/me")
        self.assertFalse(result["authenticated"])

        status, headers, _, body = self.request("/chess.html")
        self.assertEqual(status, 200)
        self.assertIn(b"Same Wi-Fi", body)
        self.assertIn("Content-Security-Policy", headers)
        self.assertEqual(headers["X-Frame-Options"], "DENY")

    def test_auth_rejects_bad_credentials_and_cross_site_posts(self):
        status, _, result, _ = self.request(
            "/api/auth",
            {"action": "register", "username": "a", "password": "short"},
        )
        self.assertEqual(status, 400)
        self.assertIn("Username", result["error"])

        status, _, _, _ = self.request(
            "/api/auth",
            {"action": "register", "username": "quiet_player", "email": "quiet.player@gmail.com", "password": "another-long-password"},
        )
        self.assertEqual(status, 200)
        status, _, result, _ = self.request(
            "/api/auth",
            {"action": "login", "username": "quiet_player", "password": "incorrect-long-password"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(result["error"], "Username or password is incorrect.")

        request = urllib.request.Request(
            self.origin + "/api/auth",
            data=json.dumps({"action": "login"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": "http://attacker.invalid"},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.opener.open(request, timeout=5)
        self.assertEqual(caught.exception.code, 403)

    def test_games_are_account_scoped(self):
        status, _, result, _ = self.request(
            "/api/auth",
            {"action": "register", "username": "player_one", "email": "player.one@gmail.com", "password": "a-unique-long-passphrase"},
        )
        self.assertEqual(status, 200)

        payload = {
            "mode": "bot",
            "difficulty": "easy",
            "result": "white",
            "moves": [{"number": 1, "white": "e4", "black": "e5"}],
        }
        status, _, result, _ = self.request("/api/games", payload)
        self.assertEqual(status, 201)
        status, _, result, _ = self.request("/api/games")
        self.assertEqual(status, 200)
        self.assertEqual(len(result["games"]), 1)
        self.assertEqual(result["games"][0]["moves"][0]["white"], "e4")
        self.assertEqual(result["games"][0]["moveCount"], 2)

        status, _, _, _ = self.request(
            "/api/auth",
            {"action": "register", "username": "player_two", "email": "player.two@gmail.com", "password": "another-unique-passphrase"},
        )
        self.assertEqual(status, 200)
        status, _, result, _ = self.request("/api/games")
        self.assertEqual(status, 200)
        self.assertEqual(result["games"], [])

    def test_registration_needs_no_email_and_history_requires_login(self):
        status, _, _, _ = self.request(
            "/api/auth",
            {"action": "register", "username": "no_email", "password": "a-unique-long-passphrase"},
        )
        self.assertEqual(status, 200)
        self.opener = urllib.request.build_opener()
        status, _, result, _ = self.request("/api/games")
        self.assertEqual(status, 401)

    def test_wifi_room_turn_order_and_move_delivery(self):
        status, _, white, _ = self.request(
            "/api/room",
            {"action": "create", "timeControl": {"seconds": 300, "increment": 3}},
        )
        self.assertEqual(status, 200)
        status, _, black, _ = self.request(
            "/api/room", {"action": "join", "code": white["code"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(black["timeControl"], {"seconds": 300, "increment": 3})
        for player in (white, black):
            status, _, _, _ = self.request(
                "/api/room",
                {"action": "ready", "code": white["code"], "token": player["token"]},
            )
            self.assertEqual(status, 200)

        status, _, _, _ = self.request(
            "/api/room",
            {
                "action": "move",
                "code": white["code"],
                "token": black["token"],
                "move": {"from": {"row": 1, "col": 4}, "to": {"row": 3, "col": 4}},
            },
        )
        self.assertEqual(status, 409)

        status, _, moved, _ = self.request(
            "/api/room",
            {
                "action": "move",
                "code": white["code"],
                "token": white["token"],
                "move": {"from": {"row": 6, "col": 4}, "to": {"row": 4, "col": 4}},
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(moved["ply"], 1)

        status, _, update, _ = self.request(
            "/api/room",
            {
                "action": "poll",
                "code": white["code"],
                "token": black["token"],
                "after": 0,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(update["moves"][0]["color"], "white")
        self.assertTrue(update["opponentOnline"])
        status, _, _, _ = self.request(
            "/api/room",
            {
                "action": "finish",
                "code": white["code"],
                "token": white["token"],
                "result": "black",
                "reason": "resignation",
            },
        )
        self.assertEqual(status, 200)
        status, _, update, _ = self.request(
            "/api/room",
            {
                "action": "poll",
                "code": white["code"],
                "token": black["token"],
                "after": 1,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(update["finishReason"], "resignation")

    def test_room_rejects_malformed_moves_and_origins(self):
        status, _, room, _ = self.request("/api/room", {"action": "create"})
        self.assertEqual(status, 200)
        request = urllib.request.Request(
            self.origin + "/api/room",
            data=json.dumps({"action": "create"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": "http://attacker.invalid"},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.opener.open(request, timeout=5)
        self.assertEqual(caught.exception.code, 403)

        status, _, joined, _ = self.request(
            "/api/room", {"action": "join", "code": room["code"]}
        )
        self.assertEqual(status, 200)
        for player in (room, joined):
            status, _, _, _ = self.request(
                "/api/room",
                {"action": "ready", "code": room["code"], "token": player["token"]},
            )
            self.assertEqual(status, 200)
        status, _, result, _ = self.request(
            "/api/room",
            {
                "action": "move",
                "code": room["code"],
                "token": room["token"],
                "move": {"from": {"row": True, "col": 0}, "to": {"row": 4, "col": 4}},
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(result["error"], "Invalid move coordinates.")


if __name__ == "__main__":
    unittest.main()
