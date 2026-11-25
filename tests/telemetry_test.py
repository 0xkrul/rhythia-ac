from contextlib import contextmanager
import hmac
from http.client import HTTPConnection
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from rac_server import Server, Store, json_bytes


@contextmanager
def running_server(clock=None):
    with tempfile.TemporaryDirectory() as folder:
        db = Path(folder) / "test.sqlite3"
        store = Store(db) if clock is None else Store(db, clock)
        try:
            with Server(0, store) as server:
                thread = Thread(target=server.serve_forever)
                thread.start()
                try:
                    yield server.server_port
                finally:
                    server.shutdown()
                    thread.join()
        finally:
            store.db.close()


def request(port, method, path, body=None, mac=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if mac is not None:
        headers["X-RAC-MAC"] = mac
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000_000
        server = running_server(lambda: self.now)
        self.port = server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        status, session = request(self.port, "POST", "/v1/session", b'{"interval_ms":1000}')
        self.assertEqual(status, 201)
        self.sid = session["session_id"]
        self.key = bytes.fromhex(session["key"])

    def report(self, seq=1, **fields):
        return json_bytes({
            "schema": 1, "session_id": self.sid, "seq": seq, "client_ms": self.now,
            "uptime_ms": 1000 * seq, "scan_ms": 3, "end": False, "facts": {},
            "findings": [], **fields,
        })

    def mac(self, seq, body):
        return hmac.digest(self.key, body + b"\n" + str(seq).encode("ascii"), "sha256").hex()

    def send(self, seq=1, **fields):
        body = self.report(seq, **fields)
        return request(self.port, "POST", "/v1/report", body, self.mac(seq, body))[0]

    def detail(self):
        status, detail = request(self.port, "GET", "/v1/sessions/" + self.sid)
        self.assertEqual(status, 200)
        self.assertNotIn("secret", detail)
        self.assertNotIn("key", detail)
        return detail

    def flag(self, code):
        return next((item for item in self.detail()["flags"] if item["code"] == code), None)

    def test_good_report(self):
        self.assertEqual(self.send(end=True), 201)
        detail = self.detail()
        self.assertEqual(detail["state"], "closed")
        self.assertEqual(detail["flags"], [])
        self.assertEqual(detail["reports"][0]["verified"], 1)

    def test_tampered_or_absent_mac(self):
        original = self.report()
        forged = self.report(scan_ms=9)
        self.assertEqual(request(self.port, "POST", "/v1/report", forged, self.mac(1, original))[0], 401)
        self.assertEqual(request(self.port, "POST", "/v1/report", original)[0], 401)
        detail = self.detail()
        self.assertEqual(detail["last_seq"], 0)
        self.assertEqual([item["code"] for item in detail["flags"]], ["bad_mac", "bad_mac"])
        self.assertEqual(detail["flags"][0]["report_id"], detail["reports"][0]["id"])

    def test_replay(self):
        self.assertEqual(self.send(), 201)
        self.assertEqual(self.send(), 409)
        self.assertIsNotNone(self.flag("replay"))

    def test_gap(self):
        self.assertEqual(self.send(3), 201)
        self.assertIsNotNone(self.flag("sequence_gap"))

    def test_silence(self):
        self.assertEqual(self.send(), 201)
        self.now += 3000
        self.assertIsNone(self.flag("missing_reports")["report_id"])
        self.now += 3000
        self.assertIsNotNone(self.flag("abrupt_end"))
        self.assertEqual(self.detail()["state"], "abrupt")

    def test_high_finding(self):
        self.assertEqual(self.send(findings=[{"check": "test", "severity": "high", "evidence": "example"}]), 201)
        self.assertIsNotNone(self.flag("high_finding")["report_id"])

    def test_clock_and_interval(self):
        self.assertEqual(self.send(), 201)
        self.now += 1000
        self.assertEqual(self.send(2, client_ms=self.now + 50000, uptime_ms=5000), 201)
        for flag in ("clock_skew", "clock_jump", "long_interval"):
            self.assertIsNotNone(self.flag(flag))


def report_once(command):
    with running_server() as port:
        result = subprocess.run(command + ["--report-once", f"http://127.0.0.1:{port}"],
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
        status, summary = request(port, "GET", "/v1/sessions")
        sessions = summary["sessions"]
        if status != 200 or len(sessions) != 1:
            raise RuntimeError(f"expected one session, got {summary}")
        status, detail = request(port, "GET", "/v1/sessions/" + sessions[0]["id"])
        if status != 200 or detail["state"] != "closed" or not any(
                report["seq"] == 1 and report["verified"] for report in detail["reports"]):
            raise RuntimeError(f"expected a verified report, got {detail}")
        print("C++ collector sent a verified report to the loopback server")


def wait_for_verified_report(port, host):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if host.poll() is not None:
            stdout, stderr = host.communicate()
            raise RuntimeError(f"agent host exited early ({host.returncode}): {stdout}{stderr}")
        _, summary = request(port, "GET", "/v1/sessions")
        for session in summary["sessions"]:
            path = "/v1/sessions/" + session["id"]
            status, detail = request(port, "GET", path)
            if status == 200 and any(report["verified"] for report in detail["reports"]):
                return path
        time.sleep(0.05)
    raise RuntimeError("agent did not send a verified report")


def agent_lifecycle(command):
    with running_server() as port, tempfile.TemporaryDirectory() as folder:
        url = f"http://127.0.0.1:{port}"
        log = Path(folder) / "agent.log"
        host = subprocess.Popen(command + [url, str(log)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            session = wait_for_verified_report(port, host)
            stdout, stderr = host.communicate("stop\n", timeout=10)
            if host.returncode:
                raise RuntimeError(f"agent host failed ({host.returncode}): {stdout}{stderr}")
            status, detail = request(port, "GET", session)
            if status != 200 or detail["state"] != "closed" or sum(
                    report["verified"] for report in detail["reports"]) < 2:
                raise RuntimeError(f"expected verified sample and close reports, got {detail}")
            print(stdout, end="")
            print("Agent sent verified sample and close reports")
        finally:
            if host.poll() is None:
                host.kill()
                host.communicate(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--client"]:
        report_once(sys.argv[2:])
    elif sys.argv[1:2] == ["--agent"]:
        agent_lifecycle(sys.argv[2:])
    else:
        unittest.main()
