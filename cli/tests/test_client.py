"""Unit tests for CorvusAPIClient retry semantics, error handling, and UUID/path routing."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import unittest

from corvus_cli.client import CorvusAPIClient, CorvusCLIError, is_uuid
from corvus_cli.config import ProfileConfig


class _ClientTestHandler(BaseHTTPRequestHandler):
    get_attempts = 0
    put_attempts = 0
    last_request: tuple[str, str, dict[str, object] | None] | None = None

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _read_json(self) -> dict[str, object] | None:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return None
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _send_json(self, status: int, body: dict[str, object]) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        type(self).last_request = ("GET", self.path, None)
        if self.path == "/api/v1/whoami":
            type(self).get_attempts += 1
            if type(self).get_attempts == 1:
                self._send_json(503, {"error": "temporarily_unavailable"})
                return
            self._send_json(200, {"subject_id": "bob@example.com"})
            return
        self._send_json(200, {"ok": True, "path": self.path})

    def do_PUT(self) -> None:  # noqa: N802
        body = self._read_json()
        type(self).last_request = ("PUT", self.path, body)
        type(self).put_attempts += 1
        self._send_json(503, {"error": "backend_busy", "error_description": "Retry later"})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_json()
        type(self).last_request = ("POST", self.path, body)
        self._send_json(201, {"secret": {"id": "22222222-2222-2222-2222-222222222222", "path": "/a/copy"}})


class TestCorvusAPIClient(unittest.TestCase):
    def setUp(self) -> None:
        _ClientTestHandler.get_attempts = 0
        _ClientTestHandler.put_attempts = 0
        _ClientTestHandler.last_request = None
        self.server = HTTPServer(("127.0.0.1", 0), _ClientTestHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.profile = ProfileConfig(
            name="test",
            url=f"http://127.0.0.1:{self.port}",
            token="corvus_pat_test_secret",
            allow_insecure_http=True,
        )
        self.client = CorvusAPIClient(self.profile, max_retries=2)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_is_uuid(self) -> None:
        self.assertTrue(is_uuid("11111111-1111-1111-1111-111111111111"))
        self.assertFalse(is_uuid("/prod/db"))

    def test_get_retries_on_503_and_put_does_not_retry(self) -> None:
        res = self.client.whoami()
        self.assertEqual(res["subject_id"], "bob@example.com")
        self.assertEqual(_ClientTestHandler.get_attempts, 2)

        with self.assertRaises(CorvusCLIError) as ctx:
            self.client.put_secret("/prod/db", {"data": {"k": "v"}})
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.error_code, "backend_busy")
        self.assertEqual(_ClientTestHandler.put_attempts, 1)

    def test_path_vs_uuid_routing(self) -> None:
        self.client.get_secret("/prod/app")
        self.assertEqual(_ClientTestHandler.last_request[1], "/api/v1/secrets/by-path?path=/prod/app")

        uid = "11111111-1111-1111-1111-111111111111"
        self.client.get_secret(uid)
        self.assertEqual(_ClientTestHandler.last_request[1], f"/api/v1/secrets/{uid}")

        self.client.duplicate_secret("/prod/app", {"name": "app-copy"})
        self.assertEqual(_ClientTestHandler.last_request[1], "/api/v1/secrets/by-path/duplicate?path=/prod/app")

        self.client.duplicate_secret(uid, {"name": "app-copy"})
        self.assertEqual(_ClientTestHandler.last_request[1], f"/api/v1/secrets/{uid}/duplicate")


if __name__ == "__main__":
    unittest.main()
